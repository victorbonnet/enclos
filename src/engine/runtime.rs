//! The engine's runtime calls: install a runtime in a sandbox (design §9
//! "Runtime adapter"). What the install puts beside the home is in
//! `staging.rs`, and a runtime's agents are in `agents.rs`. Logging it in is
//! the runtime's own command, through `enclos connect` (ADR 0024).

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::Engine;
use super::policy::{adapter_layer, differences, listen_change};
use super::releases::{LatestRelease, Releases};
use super::sandbox::{StopFailure, StopPhase};
use super::service::{
    LeftAsItIs, NotPutBack, PutBackPlan, PutBackStart, STOP_GRACE, Stops, Unit, awaits_repair,
    not_all_put_back,
};
use super::session::{END_WAIT, SessionEnd, UpdateLog, spoken};
use super::status::{Fact, bridge_activity};
use super::usage::{Removed, read_report};
use crate::bridge::ids::new_id;
use crate::error::{Error, Result};
use crate::model::audit::{Actor, Outcome};
use crate::model::count;
use crate::model::now;
use crate::model::plan::{Confirm, Plan, Planned};
use crate::model::policy::PolicyVersion;
use crate::model::runtime::{RuntimeKind, RuntimeVersion};
use crate::model::sandbox::{BackendKind, SandboxName, SandboxState};
use crate::policy::file::PolicyFile;
use crate::runtime::{RuntimeAdapter, adapter};
use crate::service::{RunState, ServiceError, ServiceLabel};
use crate::state::StateLock;

/// How `runtime install` ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallEnd {
    pub kind: RuntimeKind,
    /// How the installer's session ended.
    pub end: SessionEnd,
    /// Whether this install succeeded: its installer exited 0, and the
    /// runtime is recorded because of it.
    pub installed: bool,
    /// The runtime the sandbox records afterwards. After a failed install it
    /// is the one it had before, and the active policy allows that runtime's
    /// destinations only: none after a failed first install, this runtime
    /// after a failed reinstall.
    pub recorded: Option<RuntimeKind>,
    /// The sandbox's active policy version afterwards.
    pub policy: u32,
    /// What a person runs in the sandbox to log `kind` in and set it up,
    /// even after a failed install.
    pub login: String,
    /// The install's time limit, when its installer was still running then
    /// and was stopped: the install failed.
    pub stopped_after: Option<Duration>,
    /// After an install, the version the runtime reported and enclos
    /// recorded, for a runtime whose home holds none enclos reads (ADR
    /// 0074, proposed); or why it was not recorded. None when not asked.
    pub version: Option<std::result::Result<RuntimeVersion, String>>,
}

/// How long an install whose installer runs past its time limit
/// ([`Engine::install_runtime_within`]) may take after it to stop it and
/// record that: TERM then KILL, `STOP_GRACE` each, to the session's
/// members, the same to what they left running, the session's end, which
/// waits for the state lock up to `END_WAIT`, then the undo, with a minute
/// to spare.
pub const INSTALL_STOP_TIME: Duration =
    Duration::from_secs(4 * STOP_GRACE.as_secs() + END_WAIT.as_secs() + 60);

/// How long a runtime's version command may run after an install: it
/// answers at once, or something is wrong. Within an install's time limit,
/// it is stopped at that limit too, so the install still ends within
/// [`INSTALL_STOP_TIME`] of it.
pub const VERSION_TIME: Duration = Duration::from_secs(30);

impl InstallEnd {
    /// How the installer ended, as a person reads it after "the installer".
    pub fn ended(&self) -> String {
        match (self.stopped_after, self.end.signal) {
            (Some(limit), _) => {
                format!("did not finish within {} and was stopped", spoken(limit))
            }
            (None, Some(signal)) => format!("was ended by signal {signal}"),
            (None, None) => format!("exited with {}", self.end.exit),
        }
    }
}

/// The state of the sandbox's services after `enclos runtime update` (ADR 0074).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServicesAfter {
    /// The sandbox had services installed before the update, and they were
    /// started again afterwards.
    StartedAgain,
    /// The sandbox was running with no services installed — the state after
    /// `enclos runtime install`, or a `connect`, without a `sandbox start` —
    /// so the update ended its sessions and left it running with none.
    NotInstalledRunning,
    /// The sandbox was stopped with no services installed, and stays so.
    NotInstalled,
    /// The sandbox had no services installed when the update began, and
    /// they were installed and the sandbox recorded running while the
    /// updater ran: what installed them stands, and they were started again
    /// afterwards, on what the updater left. A `sandbox start` is refused
    /// while an update runs (ADR 0074, proposed), so this is what step 9
    /// does with what it finds, never what it plans.
    StartedMeanwhile,
    /// Step 9 failed, so what the services are now is not known: why is in
    /// [`UpdateEnd::services_error`].
    NotReconciled,
}

impl ServicesAfter {
    /// How the JSON output describes the services after the update (A12).
    pub fn as_str(self) -> &'static str {
        match self {
            ServicesAfter::StartedAgain => "started again",
            ServicesAfter::StartedMeanwhile => {
                "started again (a sandbox start installed them during the update)"
            }
            ServicesAfter::NotInstalledRunning => {
                "not installed (the sandbox runs without services)"
            }
            ServicesAfter::NotInstalled => "not installed (the sandbox was stopped)",
            ServicesAfter::NotReconciled => "not known (they could not be put back as planned)",
        }
    }
}

/// What `runtime update` read of the sandbox when it showed its plan
/// ([`Engine::update_plan`]): the runtime and the active policy version the
/// plan names, the state, the services installed (a namespace holder
/// alone included) and the sessions open, which say what the update
/// interrupts. A confirmed update given it
/// ([`Engine::update_runtime_confirmed`]) reads them again in its update
/// turn and changes nothing unless they are the same, so the person
/// authorizes the interruption they were shown and no other. Sessions are
/// told apart by their ids, which are never reused, so a stop and a start
/// in between that leave the same state are seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateSeen {
    kind: RuntimeKind,
    policy: u32,
    state: SandboxState,
    services: Vec<ServiceLabel>,
    sessions: Vec<crate::model::session::SessionId>,
}

/// Where a test's barrier is called in `runtime update`
/// ([`Engine::update_at`]).
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UpdateAt {
    /// It holds its update turn, has read the sandbox and got ready, and
    /// is about to take the lifecycle turn for step 6.
    Ready,
    /// Step 6 is done and the lifecycle turn let go; the updater command
    /// of this index is about to start.
    Command(usize),
    /// The updater ran, and step 9 is about to take the lifecycle turn.
    Reconcile,
    /// Step 9 holds the lifecycle turn, and has not read the sandbox yet.
    InTurn,
    /// Step 6 holds the lifecycle turn, has listed the services, and is
    /// about to stop them.
    StepSix,
    /// The update ended, its claim let go, and it holds no turn.
    Ended,
}

/// What step 9 of `runtime update` did ([`Engine::reconcile_after_update`]).
pub(super) struct Reconciled {
    /// The services afterwards, or why they are not as planned.
    pub services: std::result::Result<ServicesAfter, Box<(Error, String)>>,
    /// Whether a `sandbox stop` cancelled the update, as read in the
    /// lifecycle turn step 9 decided in.
    pub cancelled: bool,
    /// That turn, which the update holds to its end, its audit entry
    /// included, and lets go after its claim: `None` when it could not be
    /// taken, and nothing was done.
    pub turn: Option<std::fs::File>,
}

/// What running work the bridge's activity store reports for a sandbox
/// before `enclos runtime update` stops its services (ADR 0074).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunningWork {
    /// The bridge's activity store was read (or no bridge runs), and these
    /// `<sandbox>/<agent>` entries were reported active.
    Count { count: usize, agents: Vec<String> },
    /// The activity store could not be read; never reported as 0.
    Unknown(String),
}

/// What `enclos runtime update` tells the person in text mode before the
/// updater runs (ADR 0074).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatePreflight {
    pub kind: RuntimeKind,
    /// Adapter destinations the active policy cannot reach on port 443.
    pub policy_missing: Vec<String>,
    /// The latest release kept for this runtime (`Releases::kept()`), if any.
    pub release: Option<LatestRelease>,
    /// Running work reported by the bridge's activity store.
    pub running_work: RunningWork,
}

/// How `enclos runtime update` ended (ADR 0074).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateEnd {
    pub kind: RuntimeKind,
    /// Whether the updater succeeded and the version read back differs from
    /// the one before.
    pub updated: bool,
    /// Whether the updater exited 0 and was not stopped at its time limit.
    pub succeeded: bool,
    /// The version read before the update, when readable.
    pub before: Option<RuntimeVersion>,
    /// The version read after a successful update, or why it could not be
    /// read; `None` when the updater failed or the runtime provides none.
    pub after: Option<std::result::Result<RuntimeVersion, String>>,
    /// How the updater's session ended (the last one when the runtime runs
    /// more than one command).
    pub session: SessionEnd,
    /// The latest release kept for this runtime (`Releases::kept()`), if any.
    pub release: Option<LatestRelease>,
    /// The sandbox's active policy version, unchanged by the update.
    pub policy: u32,
    /// Adapter destinations the active policy cannot reach on port 443.
    pub policy_missing: Vec<String>,
    /// The sandbox's services afterwards.
    pub services: ServicesAfter,
    /// Running work reported by the bridge's activity store before the update.
    pub running_work: RunningWork,
    /// The update's time limit, when the updater was still running then and
    /// was stopped.
    pub stopped_after: Option<Duration>,
    /// The host path of the updater's log (`<logs>/update.log`).
    pub log: PathBuf,
    /// Why the run's final `runtime update` audit entry could not be
    /// written, when it could not: what the update did stands, and the
    /// audit log may not record this run. The command fails with it.
    pub unrecorded: Option<String>,
    /// Why step 9 could not leave the services as planned, when it could
    /// not ([`ServicesAfter::NotReconciled`]): the version and the log
    /// stand, and the command fails with it.
    pub services_error: Option<String>,
    /// Whether a `sandbox stop` cancelled the update while it ran: no
    /// updater command started after it, and the sandbox stays as that
    /// stop left it. The command fails.
    pub cancelled: bool,
}

impl UpdateEnd {
    /// How the updater ended, as a person reads it after "the <runtime> updater".
    pub fn ended(&self) -> String {
        ended_text(self.stopped_after, &self.session)
    }
}

/// Formats how an updater session ended, matching `InstallEnd::ended` and
/// spelling whole hours as `1 hour` / `N hours` (spec §3.3).
fn ended_text(stopped_after: Option<Duration>, end: &SessionEnd) -> String {
    match (stopped_after, end.signal) {
        (Some(limit), _) => {
            let secs = limit.as_secs();
            let span = if secs > 0 && secs.is_multiple_of(3600) {
                count((secs / 3600) as usize, "hour", "hours")
            } else {
                spoken(limit)
            };
            format!("did not finish within {span} and was stopped")
        }
        (None, Some(signal)) => format!("was ended by signal {signal}"),
        (None, None) => format!("exited with {}", end.exit),
    }
}

/// What an install would change, worked out without changing anything.
struct InstallPlan {
    /// The sandbox's `policy.toml`.
    overrides: String,
    active: u32,
    /// The runtime's destinations the active policy does not allow yet.
    added: Vec<String>,
    /// Whether the runtime's layer turns listening on, and the new policy
    /// listens where the active one does not (ADR 0028).
    listens: bool,
    /// Whether the runtime's layer turns listening on and `policy.toml`
    /// keeps it off, so the runtime's service cannot start.
    listen_kept_off: bool,
    /// What else the new version changes: edits to `policy.toml` not
    /// applied yet, or a newer template or built-in defaults.
    also: Vec<String>,
    proxy_runs: bool,
    /// The sandbox's backend: its host, as the plan names it, where the
    /// installer is downloaded, and who reaches what the sandbox listens on.
    backend: BackendKind,
}

impl Engine {
    /// The runtime installed in the sandbox.
    pub(super) fn runtime_of(&self, name: &SandboxName) -> Result<RuntimeKind> {
        let record = self.state.get(name)?.ok_or_else(|| Error::NoSuchSandbox {
            name: name.to_string(),
        })?;
        record.runtime.ok_or_else(|| Error::Session {
            what: format!("sandbox {name} has no runtime yet. Install one with `enclos runtime install hermes --sandbox {name}`"),
        })
    }

    /// The runtime installed in the sandbox, if any.
    pub fn runtime(&self, name: &SandboxName) -> Result<Option<RuntimeKind>> {
        let record = self.state.get(name)?.ok_or_else(|| Error::NoSuchSandbox {
            name: name.to_string(),
        })?;
        Ok(record.runtime)
    }

    /// Installs `kind` in the sandbox (ADR 0020): its destinations join the
    /// policy, its installer is downloaded on the host, as the runtime serves
    /// it then (ADR 0029), and run inside the sandbox, through the proxy, in
    /// this terminal. The audit entry names the installer's SHA-256. The runtime is recorded as installed only when the
    /// installer exits 0; otherwise the record keeps the runtime it had and
    /// the policy is resolved again from `policy.toml` with that runtime's
    /// destinations. Files written in the home stay either way.
    pub fn install_runtime(
        &self,
        by: &Actor,
        name: &SandboxName,
        kind: RuntimeKind,
        confirm: Confirm,
    ) -> Result<Planned<InstallEnd>> {
        self.install_runtime_with(by, name, adapter(kind).as_ref(), confirm)
    }

    /// [`Engine::install_runtime`], for a caller nobody watches, such as
    /// the mobile app's bridge: an installer still running `limit` after
    /// the install began, its download included, is stopped, with every process it started whatever its process
    /// group, its session's end is recorded, and the install fails, undone
    /// as when the installer exits non-zero. This takes up to
    /// [`INSTALL_STOP_TIME`] more.
    pub fn install_runtime_within(
        &self,
        by: &Actor,
        name: &SandboxName,
        kind: RuntimeKind,
        confirm: Confirm,
        limit: Duration,
    ) -> Result<Planned<InstallEnd>> {
        let runtime = adapter(kind);
        self.install_runtime_limited(by, name, runtime.as_ref(), confirm, Some(limit))
    }

    /// `install_runtime` with the adapter given, so tests can install from
    /// a file of their own.
    pub(crate) fn install_runtime_with(
        &self,
        by: &Actor,
        name: &SandboxName,
        runtime: &dyn RuntimeAdapter,
        confirm: Confirm,
    ) -> Result<Planned<InstallEnd>> {
        self.install_runtime_limited(by, name, runtime, confirm, None)
    }

    /// `install_runtime_with`, stopping the installer `limit` after now.
    pub(crate) fn install_runtime_limited(
        &self,
        by: &Actor,
        name: &SandboxName,
        runtime: &dyn RuntimeAdapter,
        confirm: Confirm,
        limit: Option<Duration>,
    ) -> Result<Planned<InstallEnd>> {
        let deadline = limit.map(|limit| Instant::now() + limit);
        let kind = runtime.kind();
        let plan = self.plan_install(name, runtime)?;
        match confirm {
            Confirm::DryRun => return Ok(Planned::DryRun(plan.describe(name, runtime))),
            Confirm::Ask if !plan.also.is_empty() => {
                return Err(needs_confirmation(kind, name, &plan.also));
            }
            _ => {}
        }
        // Outside the lock: a download takes long and changes no state. The
        // installer lands beside the home, where the sandbox cannot write.
        let (command, sha256) = self.stage_install(name, runtime)?;
        let target = format!("{name} {kind}");
        let version = self.write(
            by,
            "runtime install",
            Some(target.clone()),
            |v: &PolicyVersion| format!("policy v{}, installer sha256 {sha256}", v.version),
            |lock| {
                // Checked again under the lock: the policy may have changed.
                let plan = self.plan_install(name, runtime)?;
                if confirm == Confirm::Ask && !plan.also.is_empty() {
                    return Err(needs_confirmation(kind, name, &plan.also));
                }
                self.save_policy_for_runtime(lock, by, name, &plan.overrides, Some(kind))
            },
        )?;
        let ran = match deadline {
            None => self
                .run_in_sandbox(by, name, command, "runtime installer")
                .map(|end| (end, false)),
            Some(deadline) => {
                self.run_in_sandbox_within(by, name, command, "runtime installer", deadline)
            }
        };
        let (end, timed_out) = match ran {
            Ok(ran) => ran,
            Err(e) => {
                self.undo_install(by, name, kind, &e.to_string())?;
                return Err(e);
            }
        };
        // Told to end, it failed, even if it then exited 0: it may have
        // trapped TERM and stopped halfway.
        let stopped_after = limit.filter(|_| timed_out);
        if end.exit != 0 || stopped_after.is_some() {
            let mut failed = InstallEnd {
                kind,
                end,
                installed: false,
                recorded: None,
                policy: 0,
                login: runtime.login(),
                stopped_after,
                version: None,
            };
            let why = format!("the installer {}", failed.ended());
            (failed.policy, failed.recorded) = self.undo_install(by, name, kind, &why)?;
            return Ok(Planned::Done(failed));
        }
        self.write(
            by,
            "runtime installed",
            Some(target),
            |_| "recorded".to_owned(),
            |lock| {
                let mut record = self.state.get(name)?.ok_or_else(|| Error::NoSuchSandbox {
                    name: name.to_string(),
                })?;
                record.runtime = Some(kind);
                self.state.put(lock, &record)?;
                // A change made while the installer ran was resolved without
                // the runtime's destinations, as it was not recorded yet.
                self.resolve_with_runtime(lock, by, name)
                    .map_err(|error| Error::FailedAfter {
                        error: Box::new(error),
                        done: format!(
                            "recording {kind} as installed in sandbox {name}; a policy change made while its installer ran was not resolved again with {kind}'s destinations, which the next change of the policy, such as `enclos policy edit {name}`, does"
                        ),
                    })
            },
        )?;
        let reported = self
            .record_reported_version(by, name, runtime, deadline)
            .transpose();
        Ok(Planned::Done(InstallEnd {
            kind,
            end,
            installed: true,
            recorded: Some(kind),
            policy: version.version,
            login: runtime.login(),
            stopped_after: None,
            version: reported,
        }))
    }

    /// Read-only preflight for `enclos runtime update` (ADR 0074): checks the
    /// same preconditions as [`Engine::update_runtime`] and returns what text
    /// mode prints before the updater starts.
    pub fn update_preflight(&self, name: &SandboxName) -> Result<UpdatePreflight> {
        let kind = self.runtime_of(name)?;
        let active = self.policy(name)?;
        // The update writes no policy and its session runs under the active
        // snapshot from `state.db`, so nothing is "resolved" by it; it refuses
        // because the person's waiting change must not be overrun by a
        // lifecycle action.
        if active.pending.is_some() {
            return Err(Error::PolicyPending {
                sandbox: name.to_string(),
            });
        }
        self.claim_update(name, false)?;
        self.observe_for_update(name, kind, active.version.version)?;
        self.check_start_limits(name)?;
        let runtime = adapter(kind);
        let policy_missing = self.unreachable_destinations(name, runtime.as_ref())?;
        let release = match Releases::kept().of(self, runtime.as_ref(), now()) {
            Fact::Known(r) => Some(r),
            _ => None,
        };
        let running_work = self.running_work(name);
        Ok(UpdatePreflight {
            kind,
            policy_missing,
            release,
            running_work,
        })
    }

    /// What an update decides from, read once ([`Observed`]): the record's
    /// state, then whether services of the sandbox are installed. The
    /// refusal of a sandbox partly started ([`refuse_partly_started`]) and
    /// what step 9 puts back are decided from this one reading, never from
    /// a second, which another command may have changed in between.
    ///
    /// Also what the person is shown the plan of ([`UpdateSeen`]): the same
    /// reading, with the services and the sessions it interrupts.
    ///
    /// `kind` and `policy` are the runtime and the active policy version
    /// the plan names, read by the caller.
    fn observe_for_update(
        &self,
        name: &SandboxName,
        kind: RuntimeKind,
        policy: u32,
    ) -> Result<(Observed, UpdateSeen)> {
        let state = self.record(name)?.state;
        let mut services = self.installed_labels(name)?;
        services.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        let holder = self.label(name, Unit::Holder)?;
        // As `has_services`: a namespace holder alone does not count. Step 6
        // removes it all the same, which the plan says.
        let installed = services.iter().any(|l| *l != holder);
        let holder_installed = services.contains(&holder);
        refuse_partly_started(name, &state, installed)?;
        let mut sessions: Vec<_> = self
            .state
            .sessions(name, true)?
            .into_iter()
            .map(|s| s.id)
            .collect();
        sessions.sort_by_key(|id| id.0);
        let seen = UpdateSeen {
            kind,
            policy,
            state: state.clone(),
            services,
            sessions,
        };
        let observed = Observed {
            state,
            installed,
            holder: holder_installed,
        };
        Ok((observed, seen))
    }

    /// What `enclos runtime update` would do, as its question shows it, and
    /// what that was read from, for [`Engine::update_runtime_confirmed`]
    /// to hold the answer to. Changes nothing; refused as the update would
    /// be, a running update among the refusals.
    pub fn update_plan(&self, name: &SandboxName) -> Result<(Plan, UpdateSeen)> {
        let kind = self.runtime_of(name)?;
        let active = self.policy(name)?;
        if active.pending.is_some() {
            return Err(Error::PolicyPending {
                sandbox: name.to_string(),
            });
        }
        self.claim_update(name, false)?;
        let (observed, seen) = self.observe_for_update(name, kind, active.version.version)?;
        self.check_start_limits(name)?;
        let plan = plan_update(name, kind, active.version.version, &observed);
        Ok((plan, seen))
    }

    /// [`Engine::update_runtime`], answered yes to the question that showed
    /// the plan read as `shown` ([`Engine::update_plan`]): refused, with
    /// nothing changed, unless the sandbox is still as `shown` once this
    /// update holds its update turn. Stopped at `limit`, when given.
    pub fn update_runtime_confirmed(
        &self,
        by: &Actor,
        name: &SandboxName,
        shown: &UpdateSeen,
        limit: Option<Duration>,
    ) -> Result<Planned<UpdateEnd>> {
        let kind = self.runtime_of(name)?;
        let runtime = adapter(kind);
        self.update_runtime_shown(by, name, runtime.as_ref(), Confirm::Yes, limit, Some(shown))
    }

    /// Calls the test's barrier at `at`, when it set one.
    #[cfg(test)]
    fn update_at(&self, at: UpdateAt) {
        if let Some(barrier) = &self.update_at {
            barrier(self, at);
        }
    }

    #[cfg(not(test))]
    fn update_at(&self, _at: UpdateAt) {}

    /// Updates the sandbox's runtime with its own updater, stopping its
    /// services and sessions first and starting its services again afterwards
    /// when they were installed (ADR 0074).
    pub fn update_runtime(
        &self,
        by: &Actor,
        name: &SandboxName,
        confirm: Confirm,
    ) -> Result<Planned<UpdateEnd>> {
        let kind = self.runtime_of(name)?;
        self.update_runtime_with(by, name, adapter(kind).as_ref(), confirm)
    }

    /// [`Engine::update_runtime`], stopping the updater and every process it
    /// started after `limit`, for a caller with nobody watching such as the
    /// mobile app's bridge (ADR 0074).
    pub fn update_runtime_within(
        &self,
        by: &Actor,
        name: &SandboxName,
        confirm: Confirm,
        limit: Duration,
    ) -> Result<Planned<UpdateEnd>> {
        let kind = self.runtime_of(name)?;
        self.update_runtime_limited(by, name, adapter(kind).as_ref(), confirm, Some(limit))
    }

    /// `update_runtime` against `runtime`, so tests can substitute an adapter
    /// whose updater is a stand-in.
    pub(crate) fn update_runtime_with(
        &self,
        by: &Actor,
        name: &SandboxName,
        runtime: &dyn RuntimeAdapter,
        confirm: Confirm,
    ) -> Result<Planned<UpdateEnd>> {
        self.update_runtime_limited(by, name, runtime, confirm, None)
    }

    /// `update_runtime_with`, stopping the updater `limit` after now.
    pub(crate) fn update_runtime_limited(
        &self,
        by: &Actor,
        name: &SandboxName,
        runtime: &dyn RuntimeAdapter,
        confirm: Confirm,
        limit: Option<Duration>,
    ) -> Result<Planned<UpdateEnd>> {
        self.update_runtime_shown(by, name, runtime, confirm, limit, None)
    }

    /// `update_runtime_limited`; given `shown`, refused unless the sandbox
    /// is still as the plan the person confirmed was read
    /// ([`Engine::update_runtime_confirmed`]).
    pub(crate) fn update_runtime_shown(
        &self,
        by: &Actor,
        name: &SandboxName,
        runtime: &dyn RuntimeAdapter,
        confirm: Confirm,
        limit: Option<Duration>,
        shown: Option<&UpdateSeen>,
    ) -> Result<Planned<UpdateEnd>> {
        // An update that fails before its step 6, its updater never run,
        // puts back what an agent's command paused while it held its claim
        // and left to it, and lets that claim go in the same lifecycle turn
        // ([`Engine::put_back_paused`]): its step 6 and step 9, which would
        // have put them back with the rest, never come. A step 6 that fails
        // before any stop does so itself, in its own turn.
        let mut claim = None;
        let ended =
            self.update_runtime_claimed(by, name, runtime, confirm, limit, shown, &mut claim);
        let ended = match (ended, claim.take()) {
            (Err(error), Some(claim)) if !claim.stopping() => {
                Err(self.put_back_paused(by, name, claim, error))
            }
            (ended, claim) => {
                drop(claim);
                ended
            }
        };
        self.update_at(UpdateAt::Ended);
        ended
    }

    /// [`Engine::update_runtime_shown`], its claim kept in `claim` once
    /// taken, for the caller to let go after this returns, unless this
    /// lets it go first (in the lifecycle turn its step 9 ends in).
    #[allow(clippy::too_many_arguments)]
    fn update_runtime_claimed(
        &self,
        by: &Actor,
        name: &SandboxName,
        runtime: &dyn RuntimeAdapter,
        confirm: Confirm,
        limit: Option<Duration>,
        shown: Option<&UpdateSeen>,
        claim: &mut Option<super::holder::UpdateClaim>,
    ) -> Result<Planned<UpdateEnd>> {
        let kind = self.runtime_of(name)?;
        let active = self.policy(name)?;
        // The update writes no policy and its session runs under the active
        // snapshot from `state.db`, so nothing is "resolved" by it; it refuses
        // because the person's waiting change must not be overrun by a
        // lifecycle action.
        if active.pending.is_some() {
            return Err(Error::PolicyPending {
                sandbox: name.to_string(),
            });
        }
        // One update of a sandbox at a time: held from before the first look
        // to the end, so no other update truncates this one's log, ends its
        // sessions or runs an updater beside it; a start is refused and a
        // stop cancels it meanwhile. A dry run only asks.
        *claim = self.claim_update(name, confirm != Confirm::DryRun)?;
        // Before the dry run too, whose plan would say the services are
        // stopped and stay so. What the sandbox was doing when the update
        // began, read once: the refusal of one partly started and what step
        // 9 puts back are decided from the same reading, so a recovery that
        // records the sandbox failed between two reads cannot pass the one
        // and be taken for stopped by the other. Step 9 puts it back to
        // this, and the dry run says what it would do with it. The state
        // read again after the updater ran cannot say what the sandbox was:
        // the update's own steps leave their mark on it (F1 — a session
        // that cannot start recorded it `Failed`, and reading that as
        // "stopped by the person" left a running sandbox failed with no
        // services).
        let (observed, seen) = self.observe_for_update(name, kind, active.version.version)?;
        // The person answered yes to what they were shown: anything else
        // they did not authorize. Read in the update turn, where no start
        // comes and a stop cancels, and compared again before step 6.
        if let Some(shown) = shown
            && *shown != seen
        {
            return Err(Error::Session {
                what: format!(
                    "sandbox {name} changed after the update's plan was shown (its runtime, its active policy, its state, its services or its open sessions), so it was not updated and nothing was changed: the answer was to what was shown. Run `enclos runtime update {name}` again to see what it interrupts now."
                ),
            });
        }
        self.check_start_limits(name)?;
        let was_running = observed.state == SandboxState::Running;
        let installed = observed.installed;
        if confirm == Confirm::DryRun {
            return Ok(Planned::DryRun(plan_update(
                name,
                kind,
                active.version.version,
                &observed,
            )));
        }

        let before = match self.current_version(name, runtime) {
            Fact::Known(v) => RuntimeVersion::new(&v),
            _ => None,
        };
        let policy_missing = self.unreachable_destinations(name, runtime)?;
        let release = match Releases::kept().of(self, runtime, now()) {
            Fact::Known(r) => Some(r),
            _ => None,
        };
        let running_work = self.running_work(name);

        let update = runtime.update();
        let mut commands = Vec::new();
        let mut installer_sha256 = None;
        if update.installer {
            // Outside the lock and before stopping services: a download takes
            // long and changes no state.
            let (cmd, sha256) = self.stage_install(name, runtime)?;
            installer_sha256 = Some(sha256);
            commands.push(cmd);
        }
        commands.extend(update.commands);
        if commands.is_empty() {
            return Err(Error::Session {
                what: format!("{kind} has no updater"),
            });
        }

        // From here to the end of step 6, the sandbox's lifecycle turn is
        // held: no `sandbox start` or `sandbox stop` installs or removes its
        // services between the look below, what step 6 lists, and what it
        // removes, so the state that look reads stays the one step 6 and its
        // put-back act on. Taken after the download, which takes long, and
        // let go before the updater runs, as a stop meanwhile is the
        // person's to make (step 9).
        self.update_at(UpdateAt::Ready);
        let turn = match self.lifecycle_turn(name) {
            Ok(turn) => turn,
            Err(error) => {
                let reason = format!("the updater did not run: {error}");
                let target = Some(format!("{name} {kind}"));
                let _ = self.write_with_outcome(
                    by,
                    "runtime update",
                    target,
                    |_| Outcome::failed(reason),
                    |_| Ok(()),
                );
                let what = format!(
                    "the {} updater did not run in sandbox {name}: the other commands of the sandbox could not be waited for before stopping its services ({error}), so none was stopped and no session was ended. Fix the cause, then run `enclos runtime update {name}` again.",
                    kind.display_name()
                );
                return Err(Error::WithContext {
                    error: Box::new(error),
                    what,
                });
            }
        };
        // Looked at again before anything is stopped: getting ready, the
        // installer's download above most of all, takes long, and another
        // command may have changed the sandbox meanwhile (a recovery that
        // recorded it failed with services kept, a start, a stop). Step 6
        // and step 9 would act on what was read before, so the update stops
        // there, with nothing stopped.
        // A confirmed plan is held to all it was read from, its runtime,
        // its active policy and its sessions too; otherwise the state and
        // whether services are installed, which step 6 and step 9 act on,
        // are.
        let looked_again = self.record(name).and_then(|record| {
            let again = Observed {
                state: record.state,
                installed: self.has_services(name)?,
                holder: false,
            };
            let same_as_shown = match shown {
                Some(_) => self.runtime_of(name).and_then(|kind| {
                    let policy = self.policy(name)?.version.version;
                    self.observe_for_update(name, kind, policy)
                        .map(|(_, now)| now == seen)
                }),
                None => Ok(true),
            };
            Ok((again, same_as_shown))
        });
        let cancelled = || Error::Session {
            what: format!(
                "a `sandbox stop` of sandbox {name} cancelled its runtime update before anything was stopped, so it was not updated: the sandbox stays as that stop left it."
            ),
        };
        let changed = match looked_again {
            _ if self.update_cancelled(name) => Some(cancelled()),
            // The namespace holder alone is held to only when it was shown.
            Ok((again, Ok(true)))
                if again.state == observed.state && again.installed == observed.installed =>
            {
                None
            }
            Ok((again, same_as_shown)) => Some(
                match (
                    refuse_partly_started(name, &again.state, again.installed),
                    same_as_shown,
                ) {
                    (Err(refused), _) | (_, Err(refused)) => refused,
                    (Ok(()), _) => Error::Session {
                        what: format!(
                            "sandbox {name} changed while the update got ready (another command ran meanwhile), so it was not updated and nothing was changed: no service was stopped and no session ended. Run `enclos runtime update {name}` again."
                        ),
                    },
                },
            ),
            Err(error) => {
                let what = format!(
                    "the {} updater did not run in sandbox {name}: what the sandbox was doing could not be read again before stopping its services ({error}), so none was stopped and no session was ended. Fix the cause, then run `enclos runtime update {name}` again.",
                    kind.display_name()
                );
                Some(Error::WithContext {
                    error: Box::new(error),
                    what,
                })
            }
        };
        if let Some(error) = changed {
            let reason = format!("the updater did not run: {error}");
            let target = Some(format!("{name} {kind}"));
            let _ = self.write_with_outcome(
                by,
                "runtime update",
                target,
                |_| Outcome::failed(reason),
                |_| Ok(()),
            );
            return Err(error);
        }

        let log_path = self.update_log(name);
        let mut update_log = UpdateLog::new(log_path.clone())?;
        update_log.policy = Some(active.version.version);
        let deadline = limit.map(|l| Instant::now() + l);

        // What step 6 is about to remove and what each was doing, read just
        // before it, so that a failed step 6 can tell what it stopped from
        // what was stopped before it began, as by hand: only a running
        // sandbox's services are put back. A
        // state the manager cannot give here is not known, not "running".
        // A listing that fails here comes before any stop: the updater did
        // not run and nothing was stopped, and the run is in the audit log
        // as failed, as a failed step 6 is.
        let before_step_six: Vec<(ServiceLabel, Doing)> = match installed && was_running {
            true => match self.installed_labels(name) {
                Ok(labels) => labels
                    .into_iter()
                    .map(|label| {
                        let state = self.services.run_state(&label);
                        (label, state)
                    })
                    .collect(),
                Err(error) => {
                    let shown = kind.display_name();
                    let mut said = format!(
                        "the {shown} updater did not run in sandbox {name}: its services could not be listed before stopping them ({error}), so none was stopped and no session was ended."
                    );
                    if let Some(b) = &before {
                        said.push_str(&format!(" {shown} {b} stays recorded."));
                    }
                    said.push_str(&format!(
                        " Fix the cause, then run `enclos runtime update {name}` again."
                    ));
                    let reason = format!("the updater did not run: {error}");
                    let target = Some(format!("{name} {kind}"));
                    let _ = self.write_with_outcome(
                        by,
                        "runtime update",
                        target,
                        |_| Outcome::failed(reason),
                        |_| Ok(()),
                    );
                    return Err(Error::WithContext {
                        error: Box::new(error),
                        what: said,
                    });
                }
            },
            false => Vec::new(),
        };

        // Step 6: stop the sandbox's services and end its sessions. A stop
        // that fails part way (the proxy, removed last, refusing after the
        // runtime's services were removed) leaves the updater unrun, and the
        // sandbox is put back as it was: a running one gets back the
        // services step 6 removed, as `sandbox start` installs them (ADR
        // 0074). The run is in the audit log as failed, as a step-7 failure
        // is. From here, what runs again is step 6's put-back's or step 9's
        // to decide, not [`Engine::put_back_paused`]; a step 6 that fails
        // before it asks any stop puts back what was paused itself.
        self.update_at(UpdateAt::StepSix);
        if let Some(claim) = claim.as_mut() {
            claim.stops_services();
        }
        if let Err(StopFailure {
            error,
            phase,
            stops,
        }) = self.stop_services_and_sessions(by, name)
        {
            // A session opened after this joined no namespace holder step 6
            // removed.
            let step_six_ended = now();
            let shown = kind.display_name();
            let mut reason = format!("the updater did not run: {error}");
            let mut said = format!(
                "the {shown} updater did not run in sandbox {name}: its services and sessions could not be stopped ({error})."
            );
            if let Some(b) = &before {
                said.push_str(&format!(" {shown} {b} stays recorded."));
            }
            let put_back =
                self.put_back_after_step_six(by, name, &error, phase, &stops, &before_step_six);
            // The one whose stop failed, when it ran before step 6 or what
            // it did then could not be read: a manager may end a unit, or
            // remove it, and fail after (systemd's `stop` has steps that can
            // fail once the unit is stopped), so that stop may have ended
            // it. When what it does now cannot be read either, nothing
            // tells it still runs.
            let in_doubt = stops.failed.as_ref().filter(|failed| {
                before_step_six
                    .iter()
                    .any(|(l, was)| l == *failed && !matches!(was, Ok(RunState::Stopped)))
            });
            // A put-back that left one out, or left the one whose stop
            // failed in a state not seen running or not readable, recorded
            // the sandbox failed, or the update records it below
            // (`unrecorded`): the next update refuses it while services of it
            // are installed, until they are put back as a whole
            // ([`refuse_partly_started`]), and the person is told to do that
            // first.
            let left_out = match &put_back {
                PutBack::InstalledAgain {
                    failed,
                    left,
                    restore,
                    ..
                } => {
                    !failed.is_empty()
                        || restore.unsure.is_some()
                        || left
                            .as_ref()
                            .is_some_and(|(_, why)| why.unresolved().is_some())
                }
                PutBack::FailedAfterInstalls { .. } => true,
                // A removal step 6 recorded doing that no put-back could
                // undo: the services are missing, so the next update must
                // not be the first thing to run. So too a stop that failed
                // of one that ran, which may have ended it, when nothing
                // could be read after it: whether it runs is not known.
                PutBack::CannotTell(_, seen) => {
                    stops.done.iter().any(|l| !seen.reinstalled.contains(l)) || in_doubt.is_some()
                }
                // Only a step 6 known to have stopped one that ran gets
                // there: what it stopped was put back in no part.
                PutBack::NotStartedAgain(..) => true,
                _ => false,
            };
            // Why the sandbox is to be recorded failed here, when the
            // put-back left services it ran missing and recorded nothing
            // itself: it failed before it wrote the record, or could not
            // write it. Still recorded running, the sandbox would be taken
            // by the next update for one whose services are whole, and the
            // updater would run before they are put back.
            let unrecorded = match &put_back {
                PutBack::CannotTell(e, _) if left_out => Some(e.to_string()),
                PutBack::NotStartedAgain(e, ..) => Some(e.to_string()),
                PutBack::FailedAfterInstalls {
                    error: e,
                    recorded: None,
                    failed,
                    left,
                    restore,
                    ..
                } if !failed.is_empty()
                    || restore.unsure.is_some()
                    || left
                        .as_ref()
                        .is_some_and(|(_, why)| why.unresolved().is_some()) =>
                {
                    Some(e.to_string())
                }
                _ => None,
            };
            match put_back {
                PutBack::Nothing => {}
                PutBack::NotStopped(left) => {
                    let reported = match &left.maybe_stopping {
                        Some(_) => " as far as the service manager reports",
                        None => "",
                    };
                    // Its stops that were done stand as done, whatever is
                    // installed now.
                    reinstalled_since(&left.reinstalled, &mut reason, &mut said);
                    let other = match left.reinstalled.is_empty() {
                        true => "",
                        false => " other",
                    };
                    match left.removed_idle.as_slice() {
                        [] => said.push_str(&format!(
                            " The update stopped none of its{other} services{reported}."
                        )),
                        idle => {
                            let list = listed(idle);
                            let them = if idle.len() == 1 { "it" } else { "them" };
                            reason.push_str(&format!("; removed {list}, stopped before the update"));
                            said.push_str(&format!(
                                " The update stopped none of its{other} running services{reported}, and removed {list}, stopped before it began: `enclos sandbox start {name}` installs {them} again."
                            ));
                        }
                    }
                    if let Some(label) = &left.maybe_stopping {
                        maybe_still_stopping(label, name, &mut reason, &mut said);
                    }
                }
                PutBack::StartedMeanwhile => said.push_str(
                    " A start that ran meanwhile installed its services again, and they stay as it left them.",
                ),
                // What is known is that the service manager took the
                // installs, not that the services run: one may still fail
                // to come up, as after `sandbox start`.
                PutBack::InstalledAgain {
                    installed,
                    meanwhile,
                    restore,
                    left,
                    failed,
                } => {
                    match (installed.as_slice(), meanwhile.as_slice()) {
                        // What was left or refused is said below, with why.
                        ([], []) if left.is_some() || !failed.is_empty() => {}
                        ([], []) => {
                            reason.push_str("; none of its services was installed again");
                            said.push_str(&format!(
                                " None of the services it was stopping was installed again: `enclos sandbox start {name}` starts them."
                            ));
                        }
                        ([], _) => {}
                        (some, _) => {
                            let list = listed(some);
                            reason.push_str(&format!("; installed {list} again"));
                            said.push_str(&format!(
                                " The services it was stopping were installed again ({list}) and the service manager was asked to start them: `enclos logs {name}` shows how they start."
                            ));
                        }
                    }
                    if !meanwhile.is_empty() {
                        let list = listed(&meanwhile);
                        reason.push_str(&format!("; {list} installed again by another command"));
                        said.push_str(&format!(
                            " A command that ran meanwhile installed {list} again, which stays as it left it."
                        ));
                    }
                    if let Some((label, why)) = &left {
                        not_put_back(label, why, name, &mut reason, &mut said);
                    }
                    for n in &failed {
                        not_installed_again(n, name, true, &mut reason, &mut said);
                    }
                    left_as_they_are(&restore, name, &mut reason, &mut said);
                }
                // The manager's installs stand, whatever could not be
                // written after them, and the record says only what was
                // written to it.
                PutBack::FailedAfterInstalls {
                    error: e,
                    accepted,
                    left,
                    failed,
                    restore,
                    recorded,
                } => {
                    let unwritten = match &recorded {
                        Some(_) => format!(
                            "the audit entry of its start could not be closed ({e}), so the audit log may not say so"
                        ),
                        None => format!(
                            "the sandbox's record could not be written ({e}), so it still says what it said before"
                        ),
                    };
                    match accepted.as_slice() {
                        [] => {
                            reason.push_str(&format!(
                                "; its services were not started again; {unwritten}"
                            ));
                            said.push_str(&format!(
                                " Its services were not started again, and {unwritten}: `enclos sandbox start {name}` starts them."
                            ));
                        }
                        some => {
                            let list = listed(some);
                            reason.push_str(&format!(
                                "; installed {list} again, then {unwritten}"
                            ));
                            said.push_str(&format!(
                                " The service manager took the install of {list} again and was asked to start them, then {unwritten}: `enclos status {name}` shows what is installed."
                            ));
                        }
                    }
                    if let Some((label, why)) = &left {
                        not_put_back(label, why, name, &mut reason, &mut said);
                    }
                    let recorded_failed = matches!(recorded, Some(SandboxState::Failed { .. }));
                    for n in &failed {
                        not_installed_again(n, name, recorded_failed, &mut reason, &mut said);
                    }
                    left_as_they_are(&restore, name, &mut reason, &mut said);
                }
                PutBack::Overtaken => {
                    reason.push_str(
                        "; a command that ran meanwhile changed the sandbox, so none of its services was installed again",
                    );
                    said.push_str(&format!(
                        " A command that ran meanwhile changed the sandbox (a `sandbox stop`), so none of the services it was stopping was installed again, and the sandbox stays as that command left it: `enclos status {name}` shows it."
                    ));
                }
                PutBack::NotStartedAgain(e, restore, left) => {
                    reason.push_str(&format!("; its services were not started again ({e})"));
                    said.push_str(&format!(
                        " Its services were not started again ({e}): `enclos sandbox start {name}` starts them."
                    ));
                    if let Some((label, why)) = &left {
                        not_put_back(label, why, name, &mut reason, &mut said);
                    }
                    left_as_they_are(&restore, name, &mut reason, &mut said);
                }
                PutBack::CannotTell(e, seen) => {
                    // What its removal recorded doing stands, apart from
                    // what could not be read now, and so does what was
                    // seen: one it removed installed again since, by
                    // another command.
                    let removed: Vec<ServiceLabel> = stops
                        .done
                        .iter()
                        .filter(|l| !seen.reinstalled.contains(l))
                        .cloned()
                        .collect();
                    if !removed.is_empty() {
                        let list = listed(&removed);
                        reason.push_str(&format!("; removed {list}"));
                        said.push_str(&format!(
                            " The update removed {list} before it failed."
                        ));
                    }
                    reinstalled_since(&seen.reinstalled, &mut reason, &mut said);
                    if let Some(label) = in_doubt {
                        reason.push_str(&format!(
                            "; the stop of {label} failed and may have ended it"
                        ));
                        said.push_str(&format!(
                            " The stop of {label} failed, and may have ended it before it failed."
                        ));
                    }
                    reason.push_str(&format!("; its services were left as they were ({e})"));
                    said.push_str(&format!(
                        " Whether the update stopped its services could not be told ({e}), so they were left as they were: if one does not run, `enclos sandbox start {name}` starts them."
                    ));
                }
            }
            // A step 6 that asked no stop ended the update before it stopped
            // any service: what an agent's command paused while the update
            // held its claim, and left to it, is installed again here, in
            // this turn, before the claim is let go (ADR 0074, proposed), as
            // [`Engine::put_back_paused`] does for an update that ends
            // earlier. Its listing before step 6 did not have them, so its
            // own put-back never does.
            if phase == StopPhase::BeforeStops
                && let Err(why) = self.put_back_paused_in_turn(by, name)
            {
                reason.push_str(&format!(
                    "; runtime services an agent's command paused meanwhile were not installed again ({why})"
                ));
                said.push_str(&format!(
                    " Runtime services an agent's command paused meanwhile were not installed again ({why}): `enclos sandbox start {name}` starts them."
                ));
            }
            // Whoever installs the next namespace holder, and whatever the
            // put-back did.
            self.say_old_namespace(name, &stops, step_six_ended, &mut reason, &mut said);
            // The run's audit entry, with the sandbox recorded failed in it
            // when the put-back left services missing unrecorded, still in
            // the lifecycle turn: no start or stop, and no session's start,
            // comes between what step 6 and its put-back did and this.
            let marked = RefCell::new(None);
            let target = Some(format!("{name} {kind}"));
            let _ = self.write_with_outcome(
                by,
                "runtime update",
                target,
                |_| {
                    let note = marked
                        .borrow()
                        .as_ref()
                        .map_or(String::new(), Marked::noted);
                    Outcome::failed(format!("{reason}{note}"))
                },
                |lock| {
                    if let Some(why) = &unrecorded {
                        *marked.borrow_mut() = Some(self.mark_failed_holding(lock, name, why));
                    }
                    Ok(())
                },
            );
            // The entry could not be opened: the record is marked all the
            // same, as what keeps the next update from running first.
            let marked = match (marked.into_inner(), &unrecorded) {
                (Some(marked), _) => Some(marked),
                (None, Some(why)) => Some(match self.state.lock() {
                    Ok(lock) => self.mark_failed_holding(&lock, name, why),
                    Err(e) => Marked::NotWritten(e.to_string()),
                }),
                (None, None) => None,
            };
            if let Some(marked) = &marked {
                said.push_str(&marked.said());
            }
            match left_out {
                true => said.push_str(&format!(
                    " Fix the cause, run `enclos sandbox start {name}` to put its services back as a whole, then run `enclos runtime update {name}` again."
                )),
                false => said.push_str(&format!(
                    " Fix the cause, then run `enclos runtime update {name}` again."
                )),
            }
            // The update ends here, in the lifecycle turn: a resume that
            // takes it after finds no update, and installs what it paused
            // itself rather than leave it to this one.
            drop(claim.take());
            return Err(Error::WithContext { error, what: said });
        }
        // Step 6 is done: a stop may run while the updater does, and cancels
        // it; a start is refused until the update ends.
        drop(turn);

        // Step 7: run the updater command(s) in order. On any error, still
        // start the services again when they were installed. Each command
        // is started only if no `sandbox stop` cancelled the update, as told
        // under the state lock it is recorded under.
        let mut last_end: Option<SessionEnd> = None;
        let mut succeeded = true;
        let mut stopped_after = None;
        let mut cancelled = false;
        for (i, cmd) in commands.into_iter().enumerate() {
            self.update_at(UpdateAt::Command(i));
            let ran = self.run_update_in_sandbox(
                by,
                name,
                cmd,
                "runtime updater",
                deadline,
                &mut update_log,
            );
            let (end, timed_out) = match ran {
                Ok(Some(ran)) => ran,
                Ok(None) => {
                    cancelled = true;
                    succeeded = false;
                    break;
                }
                // Not seen to end, all it started included: no other
                // command, no step 9, and the update's mark stays.
                Err(error) if update_log.unended.is_some() => {
                    return Err(self.updater_not_ended(
                        by,
                        name,
                        kind,
                        claim.as_mut(),
                        &update_log,
                        error,
                    ));
                }
                Err(error) => {
                    // The sandbox goes back to what it was before the update
                    // began, as step 9 puts it back
                    // ([`Engine::services_after_update`]): the services start
                    // again on what the updater left unless it was stopped,
                    // or was stopped meanwhile — then it stays stopped and
                    // what the run left open is ended (ADR 0074). Whether it
                    // was running is the state from before step 6; this
                    // failure may itself have recorded `Failed` (F1: a
                    // session that cannot start is not the sandbox failing).
                    // In the lifecycle turn step 9 took, to the end: the
                    // update ends in it, so a stop after it finds none to
                    // cancel.
                    let Reconciled {
                        services: put_back,
                        turn,
                        ..
                    } = self.reconcile_after_update(by, name, installed, was_running);
                    let note = put_back.err().map(|failed| failed.1);
                    // A6: the run is in the audit log as failed, with the
                    // reason the person sees, even though it never reaches
                    // step 10 — no version was recorded and there is no
                    // session to report.
                    let reason = match &note {
                        Some(note) => format!("{error}; {note}"),
                        None => error.to_string(),
                    };
                    let target = Some(format!("{name} {kind}"));
                    let _ = self.write_with_outcome(
                        by,
                        "runtime update",
                        target,
                        |_| Outcome::failed(reason),
                        |_| Ok(()),
                    );
                    drop(claim.take());
                    drop(turn);
                    return Err(match note {
                        None => error,
                        Some(note) => Error::WithContext {
                            what: format!("{error}; then {note}"),
                            error: Box::new(error),
                        },
                    });
                }
            };
            let stopped = limit.filter(|_| timed_out);
            let failed = end.exit != 0 || stopped.is_some();
            last_end = Some(end);
            if failed {
                succeeded = false;
                stopped_after = stopped;
                break;
            }
        }
        // Cancelled before any command started: no updater ran, and the
        // sandbox stays as the stop left it.
        let Some(session) = last_end else {
            let Reconciled {
                services: put_back,
                turn,
                ..
            } = self.reconcile_after_update(by, name, installed, was_running);
            let note = put_back.err().map(|failed| failed.1);
            let reason = match &note {
                Some(note) => {
                    format!("a `sandbox stop` cancelled it before its updater ran; {note}")
                }
                None => "a `sandbox stop` cancelled it before its updater ran".to_owned(),
            };
            let _ = self.write_with_outcome(
                by,
                "runtime update",
                Some(format!("{name} {kind}")),
                |_| Outcome::failed(reason),
                |_| Ok(()),
            );
            drop(claim.take());
            drop(turn);
            let mut said = format!(
                "a `sandbox stop` of sandbox {name} cancelled its runtime update before the {} updater ran, so nothing was updated",
                kind.display_name()
            );
            if let Some(b) = &before {
                said.push_str(&format!(" and {} {b} stays recorded", kind.display_name()));
            }
            match note {
                Some(note) => said.push_str(&format!("; {note}.")),
                None => said.push_str(": the sandbox stays as that stop left it."),
            }
            return Err(Error::Session { what: said });
        };

        // Step 8: record the version the runtime then reports, only when the
        // updater succeeded. Never forget the previously recorded version on
        // failure (A3, A5, Q2).
        let after = if succeeded {
            if runtime.version_command(Path::new("")).is_some() {
                match self.record_reported_version_with(
                    by,
                    name,
                    runtime,
                    deadline,
                    true,
                    "update",
                    Some(&mut update_log),
                ) {
                    Ok(Some(v)) => Some(Ok(v)),
                    Ok(None) => None,
                    Err(why) => Some(Err(why)),
                }
            } else {
                match self.current_version(name, runtime) {
                    Fact::Known(v) => match RuntimeVersion::new(&v) {
                        Some(version) => Some(Ok(version)),
                        None => Some(Err(format!("it reported no version enclos reads ({v})"))),
                    },
                    Fact::CannotTell(why) => Some(Err(why)),
                    Fact::Absent => Some(Err("its version file is absent".to_owned())),
                    Fact::NotProvided => None,
                }
            }
        } else {
            None
        };

        // The version command not seen to end, all it started included: as
        // for an updater command, no step 9, and the update's mark stays.
        if update_log.unended.is_some() {
            let why = match &after {
                Some(Err(why)) => why.clone(),
                _ => "its version command did not end".to_owned(),
            };
            return Err(self.updater_not_ended(
                by,
                name,
                kind,
                claim.as_mut(),
                &update_log,
                Error::Session { what: why },
            ));
        }

        let updated = succeeded
            && match (&before, &after) {
                (Some(b), Some(Ok(a))) => a != b,
                (None, Some(Ok(_))) => true,
                _ => false,
            };

        // Step 9: start the services again when they were installed and the
        // sandbox was running when the update began and has not been stopped
        // since, or something meanwhile installed them; none after a
        // cancellation ([`Engine::services_after_update`]). A failure here is
        // said with the rest of the result, never in its place: the version
        // is recorded and the log written whatever becomes of the services.
        // Whether a `sandbox stop` cancelled the update is what step 9 read
        // in the lifecycle turn it decided in, held to the end of the run
        // and its audit entry: a stop that took the turn first cancelled it
        // (between commands, while one ran, before the version was asked, or
        // there), and one that takes it after finds no update to cancel.
        self.update_at(UpdateAt::Reconcile);
        let Reconciled {
            services: put_back,
            cancelled: cancelled_by_then,
            turn,
        } = self.reconcile_after_update(by, name, installed, was_running);
        let cancelled = cancelled || cancelled_by_then;
        let (services, services_error) = match put_back {
            Ok(services) => (services, None),
            Err(failed) => {
                let (_, lost) = *failed;
                (ServicesAfter::NotReconciled, Some(lost))
            }
        };

        // What the run's audit entry says: the version is recorded by then,
        // and a step 9 that failed still leaves the run accounted for (the
        // verdict's audit-row residual).
        let target = Some(format!("{name} {kind}"));
        let sha_note = installer_sha256
            .as_deref()
            .map(|sha| format!(", installer sha256 {sha}"))
            .unwrap_or_default();
        let outcome = |lost: Option<String>| -> Outcome {
            let text = if succeeded {
                match (&before, &after) {
                    (Some(b), Some(Ok(a))) if a != b => {
                        format!("updated from {b} to {a}{sha_note}")
                    }
                    (Some(_), Some(Ok(a))) => format!("unchanged at {a}{sha_note}"),
                    (None, Some(Ok(a))) => format!("updated to {a}{sha_note}"),
                    (_, Some(Err(why))) => {
                        format!("updater finished; version unreadable ({why}){sha_note}")
                    }
                    (_, None) => format!("updater finished{sha_note}"),
                }
            } else {
                let ended = ended_text(stopped_after, &session);
                let stays = before
                    .as_ref()
                    .map(|b| format!("; {b} stays"))
                    .unwrap_or_default();
                format!("the updater {ended}{stays}{sha_note}")
            };
            let text = match cancelled {
                true => format!("{text}; cancelled by a `sandbox stop`"),
                false => text,
            };
            match lost {
                // The updater ran, but the sandbox's own services could not be
                // put back: the run failed, whatever it did to the version.
                Some(lost) => Outcome::failed(format!("{text}; {lost}")),
                None if succeeded && !cancelled => Outcome::ok(text),
                None => Outcome::failed(text),
            }
        };

        // Step 10: one `runtime update` audit entry for the run, after the
        // services are started again so it never sits between stop and start.
        // The updater ran, its version is recorded and the services are as
        // step 9 left them whatever becomes of the entry: one that cannot be
        // written is said beside that result, never in place of it, so the
        // person still learns the version, the log and the services.
        let unrecorded = self
            .write_with_outcome(
                by,
                "runtime update",
                target,
                |_| outcome(services_error.clone()),
                |_| Ok(()),
            )
            .err()
            .map(|e| e.to_string());
        // The update ends here, still in the lifecycle turn.
        drop(claim.take());
        drop(turn);

        Ok(Planned::Done(UpdateEnd {
            kind,
            updated,
            succeeded,
            before,
            after,
            session,
            release,
            policy: active.version.version,
            policy_missing,
            services,
            running_work,
            stopped_after,
            log: log_path,
            unrecorded,
            services_error,
            cancelled,
        }))
    }

    /// Step 9 of `runtime update`: starts the sandbox's services again when
    /// they were `installed` and it `was_running` when the update began and
    /// has not been stopped since, and says what it left
    /// ([`ServicesAfter`]). On failure, the error and what the run's audit
    /// entry adds for it.
    ///
    /// The state is read here for what happened meanwhile only. A `sandbox
    /// stop` meanwhile removes the services itself and records `Stopped`,
    /// and installing them again would leave a stopped sandbox with
    /// services (ADR 0074: one that was stopped stays stopped with none
    /// installed); what the updater's own session left open is ended. A
    /// `Failed` state is not a stop of a sandbox that was running (see
    /// `stopped_since`). A `sandbox start` meanwhile, once step 6 let the
    /// lifecycle turn go, installed the services and recorded the sandbox
    /// running, and its decision stands as a stop's does: the services it
    /// installed started while the updater ran, maybe on files the updater
    /// was replacing, so they are started again, as for a sandbox that ran
    /// with them, and said so ([`ServicesAfter::StartedMeanwhile`]), never
    /// left out of the result. In the lifecycle turn, so that no start or
    /// stop changes the sandbox between this read and what is installed or
    /// removed on it.
    #[cfg(test)]
    pub(super) fn services_after_update(
        &self,
        by: &Actor,
        name: &SandboxName,
        installed: bool,
        was_running: bool,
    ) -> std::result::Result<ServicesAfter, Box<(Error, String)>> {
        self.reconcile_after_update(by, name, installed, was_running)
            .services
    }

    /// [`Engine::services_after_update`], with whether a `sandbox stop`
    /// cancelled the update, read in the lifecycle turn this decides in,
    /// and that turn, for the update to end in: a stop that took it first
    /// cancelled the update, and its services are left as that stop left
    /// them; one that takes it after the update's claim is let go finds no
    /// update to cancel ([`Reconciled`]).
    pub(super) fn reconcile_after_update(
        &self,
        by: &Actor,
        name: &SandboxName,
        installed: bool,
        was_running: bool,
    ) -> Reconciled {
        let turn = match self.lifecycle_turn(name) {
            Ok(turn) => turn,
            Err(error) => {
                let lost = format!("its services were left as they were ({error})");
                return Reconciled {
                    services: Err(Box::new((error, lost))),
                    cancelled: self.update_cancelled(name),
                    turn: None,
                };
            }
        };
        self.update_at(UpdateAt::InTurn);
        let cancelled = self.update_cancelled(name);
        Reconciled {
            services: self.services_in_turn(by, name, installed, was_running, cancelled),
            cancelled,
            turn: Some(turn),
        }
    }

    /// The rest of [`Engine::reconcile_after_update`], in the lifecycle
    /// turn, given whether the update was `cancelled` as read in it.
    fn services_in_turn(
        &self,
        by: &Actor,
        name: &SandboxName,
        installed: bool,
        was_running: bool,
        cancelled: bool,
    ) -> std::result::Result<ServicesAfter, Box<(Error, String)>> {
        let left = |error: Error| {
            let lost = format!("its services were left as they were ({error})");
            Box::new((error, lost))
        };
        let state_now = self.record(name).map_err(left)?.state;
        // A `sandbox stop` cancelled the update: its decision stands, and
        // nothing is installed or ended here, whatever the update began
        // from. One that did not record the sandbox stopped did not finish,
        // which is said, never covered by services started again.
        if cancelled {
            return match state_now {
                SandboxState::Stopped => Ok(ServicesAfter::NotInstalled),
                // Stopped, then a session recorded it running, with none
                // installed.
                SandboxState::Running if !self.has_services(name).map_err(left)? => {
                    Ok(ServicesAfter::NotInstalledRunning)
                }
                _ => {
                    let lost = format!(
                        "a `sandbox stop` cancelled the update and did not record the sandbox stopped, so its services were left as that stop left them: run `enclos sandbox stop {name}` again"
                    );
                    Err(Box::new((Error::Session { what: lost.clone() }, lost)))
                }
            };
        }
        let stopped = stopped_since(&state_now, was_running);
        // The same decision the dry run and the confirmation state
        // (`plan_update`), here with the state read now.
        let decided = match services_after(installed, was_running, stopped) {
            ServicesAfter::NotInstalledRunning
                if state_now == SandboxState::Running
                    && self.has_services(name).map_err(left)? =>
            {
                ServicesAfter::StartedMeanwhile
            }
            decided => decided,
        };
        match decided {
            ServicesAfter::StartedAgain | ServicesAfter::StartedMeanwhile => {
                // A recorded host or sandbox pause keeps its members down
                // (ADR 0079): they stay owed to it, for `sandbox resume`.
                self.start_sandbox_in_turn(by, name, true)
                    .map_err(|error| {
                        let lost = format!("its services were not started again ({error})");
                        Box::new((error, lost))
                    })?;
            }
            // Nothing is installed again, so end what the updater's own
            // session left open — the proxy it started for itself — as
            // `sandbox stop` ends sessions; its result is the update's, not
            // a second failure.
            ServicesAfter::NotInstalled if stopped => {
                if let Err(StopFailure { error, .. }) = self.stop_services_and_sessions(by, name) {
                    let lost = format!("its sessions were not ended ({error})");
                    return Err(Box::new((*error, lost)));
                }
            }
            // Running with no services installed, before and after.
            ServicesAfter::NotInstalled | ServicesAfter::NotInstalledRunning => {}
            ServicesAfter::NotReconciled => unreachable!("`services_after` never decides it"),
        }
        Ok(decided)
    }

    /// Ends an update whose updater, or its version command, was not seen to
    /// end, all it started included ([`UpdateLog::unended`]): no other
    /// command runs and step 9 starts no service, as they would run beside
    /// it; the update's mark is kept, so that its next update and start are
    /// refused until a `sandbox stop` finds nothing of it running
    /// ([`Engine::clear_unfinished_update`]); and the run is in the audit
    /// log as failed. `error` is how the command failed.
    fn updater_not_ended(
        &self,
        by: &Actor,
        name: &SandboxName,
        kind: RuntimeKind,
        claim: Option<&mut super::holder::UpdateClaim>,
        log: &UpdateLog,
        error: Error,
    ) -> Error {
        if let Some(claim) = claim {
            claim.keep_mark();
        }
        let unended = log.unended.as_deref().unwrap_or("not seen to end");
        let reason = format!(
            "{error}; the updater was not seen to end ({unended}), so no other command ran, its services were not started again and the update's mark stays"
        );
        let _ = self.write_with_outcome(
            by,
            "runtime update",
            Some(format!("{name} {kind}")),
            |_| Outcome::failed(reason),
            |_| Ok(()),
        );
        Error::WithContext {
            what: format!(
                "{error}. The {} updater of sandbox {name} was not seen to end, all it started included ({unended}), so no other updater command ran and its services were not started again: they would run beside it. Its next update and start are refused until `enclos sandbox stop {name}` ends every session of it and finds nothing of the update running.",
                kind.display_name()
            ),
            error: Box::new(error),
        }
    }

    /// Puts back what a failed step 6 of `runtime update` stopped, as far as
    /// what it finds now shows it stopped anything. `before` is each
    /// service installed just before step 6
    /// with what it was doing, and is empty unless the sandbox was running
    /// with services; [`step_six_left`] compares it with what is there now.
    ///
    /// Nothing is guessed: a start that ran meanwhile keeps the services it
    /// installed, a sandbox stopped meanwhile stays stopped, services that
    /// ran before and still do are not removed and installed again, a
    /// service stopped before step 6 (by hand, or given up on) or that it
    /// asked no stop of is not counted as step 6's, and when the record,
    /// the installed services or what one was or is doing cannot be read
    /// nothing is started. `phase` is how far step 6 got, and `stops` each
    /// stop it asked and how that ended, as its own call path reports them:
    /// a failure before any stop ([`StopPhase::BeforeStops`]) stopped
    /// nothing, so nothing is read or started whatever the services do now;
    /// only the stop it asked that failed may have left that service being
    /// stopped by the manager, or removed. What is installed afterwards is
    /// never read for which stops step 6 asked: a service gone that it asked
    /// no stop of went by hand or by another command. The audit log is not
    /// read for this. Services are installed again, as `sandbox start`
    /// installs them, only when the sandbox still runs and one that ran
    /// before step 6 is one step 6 removed, or the one whose stop failed and
    /// that is gone, stopped or still being stopped by the manager; and only
    /// those ([`Restore`]), every other staying as it is. The one whose stop
    /// failed and that the manager reports running is not among them: it is
    /// not stopped again, and what step 6 removed is put back beside it.
    /// That start asks again, under its lock, what the one step 6 was
    /// stopping does: stopped, it removes it there, trying again the removal
    /// that failed, and installs it; still being stopped, or not readable,
    /// it leaves it as it is and says so, as a stop asked again could end
    /// one another command installed since; and it puts the others back
    /// either way.
    ///
    /// The check and the start are not one step under the lock (a start
    /// removes the services outside it, as a stop does), so the start
    /// checks again under its lock that the record is as read here, and
    /// leaves alone what another start installed meanwhile
    /// ([`Engine::put_back_services`], which says what it still cannot
    /// see).
    fn put_back_after_step_six(
        &self,
        by: &Actor,
        name: &SandboxName,
        error: &Error,
        phase: StopPhase,
        stops: &Stops,
        before: &[(ServiceLabel, Doing)],
    ) -> PutBack {
        if before.is_empty() {
            return PutBack::Nothing;
        }
        // Step 6 asked no stop: what its services do now is not its doing,
        // even one that stopped or went since the update read them (by
        // hand, or on its own), so none is installed again.
        if phase == StopPhase::BeforeStops {
            return PutBack::NotStopped(Untouched::default());
        }
        // Step 6 found the services installed again under the lock, after it
        // removed them: they are that start's, and it recorded the sandbox
        // running.
        if matches!(error.root(), Error::StartedWhileStopping { .. }) {
            return PutBack::StartedMeanwhile;
        }
        let state = match self.record(name) {
            Err(e) => return PutBack::CannotTell(e, Untouched::default()),
            // Stopped meanwhile: it stays stopped, with none installed.
            Ok(r) if stopped_since(&r.state, true) => return PutBack::Nothing,
            Ok(r) => r.state,
        };
        let now = match self.installed_labels(name) {
            Err(e) => return PutBack::CannotTell(e, Untouched::default()),
            Ok(now) => now,
        };
        // Which stops step 6 asked and how each ended come from its own
        // removal: the error alone cannot tell a refused stop from a refused
        // listing, both the manager's, and what is installed now cannot tell
        // a unit step 6's failed stop removed from one removed by hand.
        let restore = match step_six_left(before, stops, &now, |l| self.services.run_state(l)) {
            StepSixLeft::CannotTell(e, seen) => return PutBack::CannotTell(e.into(), seen),
            StepSixLeft::NotStopped(left) => return PutBack::NotStopped(left),
            StepSixLeft::Stopped(restore) => restore,
        };
        // The record as read above is what the start checks again under
        // its lock: a stop that ran since stays done.
        // The one whose stop cannot be told is left as it is, and the
        // put-back records the sandbox failed for it, as it may not run.
        let plan = PutBackPlan {
            absent: &restore.absent,
            replace: restore.replace.as_ref(),
            unsure: restore.unsure.as_ref(),
            state: &state,
        };
        match self.put_back_services(by, name, &plan) {
            Ok(PutBackStart::Overtaken) => PutBack::Overtaken,
            Ok(PutBackStart::Installed {
                started,
                meanwhile,
                left,
                failed,
            }) => PutBack::InstalledAgain {
                installed: started.labels,
                meanwhile,
                restore,
                left,
                failed,
            },
            Ok(PutBackStart::FailedAfterInstalls {
                error,
                accepted,
                left,
                failed,
                recorded,
            }) => PutBack::FailedAfterInstalls {
                error,
                accepted,
                left,
                failed,
                restore,
                recorded,
            },
            Ok(PutBackStart::NoneInstalled { error, left }) => {
                PutBack::NotStartedAgain(error, restore, Some(left))
            }
            Err(e) => PutBack::NotStartedAgain(e, restore, None),
        }
    }

    /// Running work reported by the bridge's activity store for sandbox `name`.
    fn running_work(&self, name: &SandboxName) -> RunningWork {
        let (activity, unreadable) = bridge_activity(&self.layout.app_store());
        if let Some(why) = unreadable {
            return RunningWork::Unknown(why);
        }
        let prefix = format!("{name}/");
        let mut agents: Vec<String> = activity
            .into_iter()
            .filter(|(k, a)| k.starts_with(&prefix) && !a.kinds().is_empty())
            .map(|(k, _)| k)
            .collect();
        agents.sort();
        RunningWork::Count {
            count: agents.len(),
            agents,
        }
    }

    /// Asks the runtime its version, with its own command in the sandbox,
    /// and records it (ADR 0074, proposed), for a runtime whose home holds
    /// none enclos reads: none for another. The command is stopped after
    /// [`VERSION_TIME`], or at `deadline`, the install's, if sooner. When
    /// it cannot tell, the version recorded before is forgotten, as it may
    /// be the one this install replaced; and why is given.
    pub(super) fn record_reported_version(
        &self,
        by: &Actor,
        name: &SandboxName,
        runtime: &dyn RuntimeAdapter,
        deadline: Option<Instant>,
    ) -> std::result::Result<Option<RuntimeVersion>, String> {
        self.record_reported_version_with(by, name, runtime, deadline, false, "install", None)
    }

    /// Shared version-recording path for install and update. When
    /// `keep_on_failure` is true (update semantics, ADR 0074), a version
    /// that cannot be read keeps the version previously recorded in
    /// `state.db` instead of forgetting it.
    #[allow(clippy::too_many_arguments)]
    fn record_reported_version_with(
        &self,
        by: &Actor,
        name: &SandboxName,
        runtime: &dyn RuntimeAdapter,
        deadline: Option<Instant>,
        keep_on_failure: bool,
        what: &str,
        update_log: Option<&mut UpdateLog>,
    ) -> std::result::Result<Option<RuntimeVersion>, String> {
        let kind = runtime.kind();
        let target = Some(format!("{name} {kind}"));
        let version = match self.ask_version(by, name, runtime, deadline, what, update_log) {
            Ok(None) => return Ok(None),
            Ok(Some(version)) => version,
            Err(why) => {
                if keep_on_failure {
                    let _ = self.write(
                        by,
                        "runtime version",
                        target,
                        |_| format!("not reported: {why}; previous version kept"),
                        |_| Ok(()),
                    );
                    return Err(why);
                }
                let forgot = self.write(
                    by,
                    "runtime version",
                    target,
                    |_| format!("not reported: {why}"),
                    |lock| {
                        self.state
                            .forget_runtime_version(lock, name)
                            .map_err(Into::into)
                    },
                );
                return Err(match forgot {
                    Ok(_) => why,
                    Err(e) => format!(
                        "{why}; and the version recorded before could not be forgotten, so `enclos status` may show it: {e}"
                    ),
                });
            }
        };
        self.write(
            by,
            "runtime version",
            target,
            |_| format!("reported {version}"),
            |lock| {
                self.state
                    .put_runtime_version(lock, name, kind, &version, now())?;
                Ok(())
            },
        )
        .map_err(|e| e.to_string())?;
        Ok(Some(version))
    }

    /// What the runtime's version command reports, read from its report
    /// in the home, which it writes, as a usage report is read.
    fn ask_version(
        &self,
        by: &Actor,
        name: &SandboxName,
        runtime: &dyn RuntimeAdapter,
        deadline: Option<Instant>,
        what: &str,
        update_log: Option<&mut UpdateLog>,
    ) -> std::result::Result<Option<RuntimeVersion>, String> {
        let home = self.sandbox_home(name);
        let id = new_id().map_err(|e| format!("cannot name its version report: {e}"))?;
        let report = home.join(format!(".enclos-version-{id}"));
        let Some(command) = runtime.version_command(&report) else {
            return Ok(None);
        };
        let now = Instant::now();
        let stop = deadline.map_or(now + VERSION_TIME, |d| d.min(now + VERSION_TIME));
        if stop <= now {
            return Err(format!(
                "the {what}'s time limit left no time to ask its version"
            ));
        }
        let _remove = Removed(report.clone());
        let (ended, stopped) = match update_log {
            // During a runtime update, run as `Starting::Update` so asking
            // the version does not flip a stopped sandbox back to `Running`
            // (ADR 0074), and not at all once a `sandbox stop` cancelled it.
            Some(log) => self
                .run_update_in_sandbox(by, name, command, "runtime version", Some(stop), log)
                .and_then(|ran| {
                    ran.ok_or_else(|| Error::Session {
                        what: "a `sandbox stop` cancelled the update before its version was asked"
                            .to_owned(),
                    })
                }),
            None => self.run_exec_in_sandbox_within(by, name, command, "runtime version", stop),
        }
        .map_err(|e| e.to_string())?;
        match (stopped, ended.signal) {
            (true, _) => {
                return Err(format!(
                    "its version command did not answer within {} and was stopped",
                    spoken(stop - now)
                ));
            }
            (false, Some(signal)) => {
                return Err(format!("its version command was ended by signal {signal}"));
            }
            (false, None) if ended.exit != 0 => {
                return Err(format!("its version command exited with {}", ended.exit));
            }
            (false, None) => {}
        }
        let text =
            read_report(&report, &home).map_err(|why| format!("its version report {why}"))?;
        let version = runtime.reported_version(&text).and_then(|v| {
            RuntimeVersion::new(&v).ok_or_else(|| "it reported no version enclos reads".to_owned())
        })?;
        Ok(Some(version))
    }

    fn plan_install(
        &self,
        name: &SandboxName,
        runtime: &dyn RuntimeAdapter,
    ) -> Result<InstallPlan> {
        let kind = runtime.kind();
        let active = self.policy(name)?;
        // The install resolves `policy.toml`, which holds the pending
        // change: it would be in force without the restart it needs.
        if active.pending.is_some() {
            return Err(Error::PolicyPending {
                sandbox: name.to_string(),
            });
        }
        let record = self.state.get(name)?.ok_or_else(|| Error::NoSuchSandbox {
            name: name.to_string(),
        })?;
        if let Some(other) = record.runtime.filter(|a| *a != kind) {
            return Err(Error::Session {
                what: format!(
                    "sandbox {name} already has {other}; one runtime per sandbox (ADR 0003)"
                ),
            });
        }
        let overrides = self.layout.read_policy(name.as_str())?;
        let snapshot = self.checked_policy_with(
            name,
            &overrides,
            Some(adapter_layer(kind)),
            self.recorded_backend(name)?,
        )?;
        let layer = PolicyFile::parse(&format!("{kind} adapter"), runtime.endpoints())?;
        let expected: Vec<&str> = layer.network.allow_add.iter().map(String::as_str).collect();
        let added = layer
            .network
            .allow_add
            .iter()
            .filter(|d| !active.snapshot.policy.net.allow.contains(d))
            .cloned()
            .collect();
        let mut also = differences(&active.snapshot.policy, &snapshot.policy, &expected);
        // Listening the adapter's layer turns on is what the runtime brings,
        // like its destinations (ADR 0028); any other change of it is an edit
        // of `policy.toml`, which stays an "also" change. Kept off by
        // `policy.toml`, the runtime's service cannot start, which the plan
        // says.
        let asks = layer.network.listen == Some(true);
        let listening = snapshot.policy.net.listen;
        if asks && listening {
            also.retain(|c| *c != listen_change(true));
        }
        Ok(InstallPlan {
            overrides,
            active: active.version.version,
            added,
            listens: asks && listening && !active.snapshot.policy.net.listen,
            listen_kept_off: asks && !listening,
            also,
            proxy_runs: self.proxy_runs(name)?,
            backend: record.backend,
        })
    }

    /// After a failed install, the policy is resolved again with the
    /// runtime the record has: an install records its runtime only on
    /// success, so that is the one the sandbox had before, none or the same
    /// one, unless another install succeeded meanwhile. Returns the
    /// active version and that runtime.
    fn undo_install(
        &self,
        by: &Actor,
        name: &SandboxName,
        kind: RuntimeKind,
        why: &str,
    ) -> Result<(u32, Option<RuntimeKind>)> {
        let (version, recorded) = self.write(
            by,
            "runtime install failed",
            Some(format!("{name} {kind}")),
            |(v, recorded): &(PolicyVersion, Option<RuntimeKind>)| match recorded {
                Some(kept) => format!(
                    "{why}; {kept} still recorded as installed, under policy v{}",
                    v.version
                ),
                None => format!("{why}; policy v{} without {kind}'s destinations", v.version),
            },
            |lock| {
                let record = self.state.get(name)?.ok_or_else(|| Error::NoSuchSandbox {
                    name: name.to_string(),
                })?;
                // A change saved as pending while the installer ran stays
                // pending.
                Ok((self.resolve_again(lock, by, name)?, record.runtime))
            },
        )?;
        Ok((version.version, recorded))
    }

    /// The sandbox's home folder, which is `~` for everything that runs in it.
    pub fn sandbox_home(&self, name: &SandboxName) -> PathBuf {
        self.layout.sandbox_home(name.as_str())
    }
}

impl InstallPlan {
    fn describe(&self, name: &SandboxName, runtime: &dyn RuntimeAdapter) -> Plan {
        let kind = runtime.kind();
        let mut changes = Vec::new();
        match self.added.len() {
            0 if self.also.is_empty() && !self.listens && !self.listen_kept_off => {
                changes.push(format!(
                    "keep the policy of sandbox {name} at v{}: it already allows what {kind} needs",
                    self.active
                ))
            }
            0 if self.also.is_empty() && !self.listens => changes.push(format!(
                "keep the policy of sandbox {name} at v{}",
                self.active
            )),
            0 => changes.push(format!(
                "change the policy of sandbox {name} for {kind}, as a new policy version"
            )),
            n => changes.push(format!(
                "allow the {n} destinations {kind} needs in sandbox {name}, as a new policy version: {}",
                self.added.join(", ")
            )),
        }
        if self.listens {
            changes.push(format!(
                "let sandbox {name} listen for {kind} (ADR 0028), {}",
                self.backend.listening()
            ));
        }
        if self.listen_kept_off {
            changes.push(format!(
                "keep sandbox {name} from listening, as its policy.toml sets `listen = false`: {kind}'s service cannot start without it (ADR 0028)"
            ));
        }
        changes.extend(self.also.iter().map(|c| format!("also {c}")));
        changes.push(format!(
            "download the {kind} installer from {} on {}, as it is served now (ADR 0029), and record its SHA-256",
            runtime.installer().url,
            self.backend.host()
        ));
        if !self.proxy_runs {
            changes.push(format!("start the proxy of sandbox {name}"));
        }
        changes.push(format!(
            "run the installer in sandbox {name} under that policy, in this terminal, and record {kind} as its runtime if the installer exits 0"
        ));
        if runtime.version_command(Path::new("")).is_some() {
            changes.push(format!(
                "then ask {kind} its version in sandbox {name}, and record it for `enclos status`"
            ));
        }
        Plan {
            changes,
            ..Plan::default()
        }
    }
}

/// Whether the sandbox is stopped after the update began. A sandbox that was
/// running and is now `Stopped` was stopped meanwhile: it stays stopped, with
/// none installed (ADR 0074). A sandbox that was not running and is not
/// running now is stopped, `Failed` included. A `Failed` recorded on a
/// sandbox that was running is not a stop: `stop_services_and_sessions`
/// records it when session members survive the stop, and before F1's fix the
/// update's own session failing to start did too.
fn stopped_since(state: &SandboxState, was_running: bool) -> bool {
    match state {
        SandboxState::Stopped => true,
        SandboxState::Running => false,
        _ => !was_running,
    }
}

/// What `runtime update` read of the sandbox before it began
/// ([`Engine::observe_for_update`]).
#[derive(Debug, PartialEq, Eq)]
struct Observed {
    /// The record's state.
    state: SandboxState,
    /// Whether services of it, but a namespace holder alone, are installed.
    installed: bool,
    /// Whether its namespace holder is installed, which step 6 removes with
    /// the rest: said in the plan, and held to when it was shown
    /// ([`UpdateSeen`]).
    holder: bool,
}

/// Refuses to update a sandbox recorded failed with services of it
/// installed (`installed`), as a put-back after a failed step 6 leaves one
/// when it installed some of its services again and not others: the update
/// takes a sandbox that is not recorded running for one that was not
/// running, so its step 6 would remove the services the put-back kept, with
/// nothing to put them back after another failure, and its step 9 would not
/// install them again. Which services a failed sandbox meant to run is not
/// recorded, so none is guessed: the person puts them back as a whole, or
/// removes them, first.
///
/// One recorded as awaiting a whole start ([`awaits_repair`]) is refused
/// however many services are installed, none included: a put-back that
/// could install none, or a removal that took the last, leaves services it
/// ran missing all the same, and an update would take it for a stopped
/// sandbox and finish without them. Only a whole `sandbox start` or a
/// `sandbox stop` that succeeds clears that.
fn refuse_partly_started(name: &SandboxName, state: &SandboxState, installed: bool) -> Result<()> {
    let SandboxState::Failed { reason } = state else {
        return Ok(());
    };
    if awaits_repair(state) {
        return Err(Error::Session {
            what: format!(
                "sandbox {name} is recorded failed ({reason}), so it was not updated and nothing was changed: services it ran are not all back, and an update would take it for a stopped sandbox and not put them back. Run `enclos sandbox start {name}` to put its services back as a whole, or `enclos sandbox stop {name}` to remove them, then run `enclos runtime update {name}` again."
            ),
        });
    }
    if !installed {
        return Ok(());
    }
    Err(Error::Session {
        what: format!(
            "sandbox {name} is recorded failed ({reason}) with services of it installed, so it was not updated and nothing was changed: an update would remove them and, as it starts again only the services of a sandbox recorded running, would not install them again. Run `enclos sandbox start {name}` to put its services back as a whole, or `enclos sandbox stop {name}` to remove them, then run `enclos runtime update {name}` again."
        ),
    })
}

/// What a failed step 6 of `runtime update` did to the services it was
/// stopping ([`Engine::put_back_after_step_six`]).
enum PutBack {
    /// The sandbox was not running with services, or was stopped meanwhile:
    /// nothing is installed again.
    Nothing,
    /// No service that ran before step 6 is known stopped by it.
    NotStopped(Untouched),
    /// A start that ran meanwhile installed them again.
    StartedMeanwhile,
    /// Those it stopped that ran were installed again, `installed`, and the
    /// service manager took their start, which says nothing yet of whether
    /// they run; `meanwhile` were installed again by another command, and
    /// stay as it left them. What `restore` left as it is, is said too, and
    /// `left`, the one whose stop failed when the start left it as it is;
    /// and `failed`, those whose install was refused or not asked, each left
    /// as it is beside those installed.
    InstalledAgain {
        installed: Vec<ServiceLabel>,
        meanwhile: Vec<ServiceLabel>,
        restore: Restore,
        left: Option<(ServiceLabel, LeftAsItIs)>,
        failed: Vec<NotPutBack>,
    },
    /// The start asked the manager to install some of them, then failed
    /// (`error`) to write the sandbox's record or its audit entry: the
    /// manager took the install of `accepted`, `failed` were refused or not
    /// asked, and what `restore` and `left` left as it is, is said too.
    /// `recorded` is the state written to the record, when it was (the
    /// audit entry failed); `None` when the record could not be written.
    FailedAfterInstalls {
        error: Error,
        accepted: Vec<ServiceLabel>,
        left: Option<(ServiceLabel, LeftAsItIs)>,
        failed: Vec<NotPutBack>,
        restore: Restore,
        recorded: Option<SandboxState>,
    },
    /// A lifecycle command (a `sandbox stop`) changed the record after it
    /// was read and before anything was installed: its decision stands, and
    /// nothing was installed again.
    Overtaken,
    /// They were removed, and could not be installed again; what `restore`
    /// left as it is, is said too, and the one whose stop failed when the
    /// start found it and removed it or left it as it is before it failed.
    NotStartedAgain(Error, Restore, Option<(ServiceLabel, LeftAsItIs)>),
    /// The record, the installed services, or what one was or is doing
    /// could not be read, so they were left as they were; what was seen
    /// before that ([`Untouched`]), when anything, is said too.
    CannotTell(Error, Untouched),
}

/// What [`Engine::mark_failed_holding`] did with the sandbox's record.
enum Marked {
    /// It recorded the sandbox failed.
    Recorded,
    /// The put-back had recorded it failed already.
    Already,
    /// It said stopped, or is gone: another command's state, left as it is.
    Left,
    /// The record could not be read or written, and why.
    NotWritten(String),
}

impl Marked {
    /// What the run's audit entry adds for it.
    fn noted(&self) -> String {
        match self {
            Marked::Recorded => "; recorded the sandbox failed".to_owned(),
            Marked::Already | Marked::Left => String::new(),
            Marked::NotWritten(e) => format!("; the sandbox could not be recorded failed ({e})"),
        }
    }

    /// What the person is told of it.
    fn said(&self) -> String {
        match self {
            Marked::Recorded | Marked::Already => {
                " The sandbox is recorded failed, as services it ran are not all back.".to_owned()
            }
            Marked::Left => String::new(),
            Marked::NotWritten(e) => format!(
                " The sandbox could not be recorded failed ({e}), so its record may still say it runs with services it ran not all back."
            ),
        }
    }
}

/// What the service manager says a unit is doing, or why it cannot.
pub(super) type Doing = std::result::Result<RunState, ServiceError>;

/// What a failed step 6 did to the services that were installed just before
/// it, given what is installed now ([`step_six_left`]).
#[derive(Debug, PartialEq, Eq)]
pub(super) enum StepSixLeft {
    /// One that ran before step 6 is gone, or is the one it was stopping
    /// and is stopped or being stopped, or one being stopped before it is
    /// gone or is the one it was stopping: those are to be put back.
    Stopped(Restore),
    /// None that ran is known stopped.
    NotStopped(Untouched),
    /// None that ran is known stopped, and what one was or is doing could
    /// not be read: it may have been. What was seen of the others stands
    /// beside it, such as one step 6 removed that is installed again.
    CannotTell(ServiceError, Untouched),
}

/// What a failed step 6 left that is not to be put back: alone, what one
/// that has nothing to put back left changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Untouched {
    /// The one whose stop failed, which the manager reports running: it
    /// may have taken that stop and not finished it, as launchd's `bootout`
    /// can be, so it may yet stop.
    pub maybe_stopping: Option<ServiceLabel>,
    /// Those stopped before step 6 began that it removed.
    pub removed_idle: Vec<ServiceLabel>,
    /// Those that ran before step 6 and that it removed, its stop of each
    /// done, that another command installed again before the update looked:
    /// they were stopped, which stands as done, and they stay as that
    /// command left them.
    pub reinstalled: Vec<ServiceLabel>,
}

/// What a failed step 6 that stopped a running service is to put back, and
/// what it leaves as it is. Only `absent` and `replace` are installed again,
/// so one stopped before step 6, one it asked no stop of, and the one whose
/// stop failed while it may still run stay as they are.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Restore {
    /// Those that ran before step 6 and that it removed, gone now, in its
    /// order: the one whose stop failed among them when the manager removed
    /// its unit and failed after.
    pub absent: Vec<ServiceLabel>,
    /// The one whose stop failed, still installed and stopped or being
    /// stopped: asked again under the put-back's lock, and removed and
    /// installed only if it is stopped by then.
    pub replace: Option<ServiceLabel>,
    /// What is left as it was: the one whose stop failed when the manager
    /// reports it running, which is not stopped again, and those stopped
    /// before step 6 that it removed.
    pub left: Untouched,
    /// The one whose stop failed, still installed, when whether step 6
    /// stopped it cannot be told (what it does now, or what it did before,
    /// could not be read): left as it is, as a stop asked again would
    /// interrupt it if it runs.
    pub unsure: Option<(ServiceLabel, ServiceError)>,
}

/// Compares what each service was doing just before step 6 (`before`, in
/// the order step 6 removes them, the proxy last) with the stops step 6
/// asked and how each ended (`stops`, from its own removal), what is
/// installed `now`, and what `run_state` says of the one whose stop failed.
///
/// Only a service step 6 asked a stop of can be step 6's: one it removed
/// (its stop was done), and the one whose stop failed. Any other counts for
/// nothing whatever it does now, gone or not: step 6 asked it nothing, so
/// one that stopped or went since did so on its own, by hand, or by another
/// command. One step 6 removed that is installed again now was installed by
/// another command, and stays as it is. One stopped before step 6 counts
/// for nothing either, but is said when step 6 removed it. One the manager
/// was already stopping before step 6 counts as one that ran when step 6
/// removed it or was stopping it. The one whose stop failed counts as
/// removed when it is gone (the manager removed its unit, then failed),
/// and as stopped when it is stopped or being stopped, unless its state
/// before could not be read: then stopped now cannot be told from stopped
/// by hand. One whose state before could not be read and that step 6
/// removed counts as one that ran.
///
/// When one is known stopped, what is put back is each that ran and that
/// step 6 removed, and the one whose stop failed only when it is known
/// stopped or being stopped: the start that puts it back asks again under
/// its lock, and removes and installs it only if it is stopped by then
/// ([`Engine::put_back_services`]). The one whose stop
/// failed and that the manager reports running, or whose stop cannot be
/// told, is left as it is beside them: asking its stop again would
/// interrupt what runs, and a refusal would keep the others from being put
/// back.
pub(super) fn step_six_left(
    before: &[(ServiceLabel, Doing)],
    stops: &Stops,
    now: &[ServiceLabel],
    run_state: impl Fn(&ServiceLabel) -> Doing,
) -> StepSixLeft {
    let mut unsure = None;
    let mut left = Untouched::default();
    let mut removed = Vec::new();
    let mut replace = None;
    for (label, was) in before {
        let idle = matches!(was, Ok(RunState::Stopped));
        let done = stops.done.contains(label);
        let failed_at = stops.failed.as_ref() == Some(label);
        let installed = now.contains(label);
        // Asked no stop: not step 6's.
        if !(done || failed_at) {
            continue;
        }
        // Removed, and installed again since by another command: step 6
        // stopped it, which is said, and it stays as that command left it.
        if done && installed {
            if !idle {
                left.reinstalled.push(label.clone());
            }
            continue;
        }
        if !installed {
            match idle {
                true => left.removed_idle.push(label.clone()),
                false => removed.push(label.clone()),
            }
            continue;
        }
        // The one whose stop failed, still installed; stopped before, it
        // goes where it goes on its own.
        if idle {
            continue;
        }
        match (run_state(label), was) {
            (Ok(RunState::Stopping), _) | (Ok(RunState::Stopped), Ok(_)) => {
                replace = Some(label.clone());
            }
            (Ok(RunState::Stopped), Err(e)) => unsure = Some((label.clone(), e.clone())),
            (Ok(RunState::Runs), _) => left.maybe_stopping = Some(label.clone()),
            (Err(e), _) => unsure = Some((label.clone(), e)),
        }
    }
    if !removed.is_empty() || replace.is_some() {
        return StepSixLeft::Stopped(Restore {
            absent: removed,
            replace,
            left,
            unsure,
        });
    }
    match unsure {
        Some((_, e)) => StepSixLeft::CannotTell(e, left),
        None => StepSixLeft::NotStopped(left),
    }
}

/// Says, in the audit `reason` and the error, that the manager reports
/// `label` running after the stop of it that failed, and may still be
/// ending it.
fn maybe_still_stopping(
    label: &ServiceLabel,
    name: &SandboxName,
    reason: &mut String,
    said: &mut String,
) {
    reason.push_str(&format!("; {label} may still be stopping"));
    said.push_str(&format!(
        " The service manager reports {label} running, but may still be ending it after the stop that failed: if it stops, `enclos sandbox start {name}` starts it again."
    ));
}

/// Says, in the audit `reason` and the error, that the put-back left
/// `label`, the one whose stop failed, as it is, and why: the others were
/// put back beside it.
pub(super) fn not_put_back(
    label: &ServiceLabel,
    why: &LeftAsItIs,
    name: &SandboxName,
    reason: &mut String,
    said: &mut String,
) {
    match why {
        LeftAsItIs::Runs => {
            reason.push_str(&format!(
                "; {label} was left as it is: it ran when looked at again, after the stop of it that failed"
            ));
            said.push_str(&format!(
                " The service manager reported {label} running when the update looked again, after the stop of it that failed: that stop may not have ended it, or another command or the manager may have started it again, which cannot be told apart, so it was left as it is, not stopped again: if it does not run, `enclos sandbox start {name}` starts it."
            ));
        }
        LeftAsItIs::StillStopping => {
            reason.push_str(&format!(
                "; {label} was not started again: it was still being stopped"
            ));
            said.push_str(&format!(
                " The service manager still reported {label} being stopped, so it was left as it is, not stopped again and not started again: once it has stopped, `enclos sandbox start {name}` starts it."
            ));
        }
        LeftAsItIs::CannotTell(e) => {
            reason.push_str(&format!(
                "; {label} was not started again: what it does could not be read ({e})"
            ));
            said.push_str(&format!(
                " What {label} does could not be read ({e}), so it was left as it is and not started again: if it does not run, `enclos sandbox start {name}` starts it."
            ));
        }
        LeftAsItIs::NotRemoved(e) => {
            reason.push_str(&format!(
                "; {label} was not started again: its unit could not be removed first ({e})"
            ));
            said.push_str(&format!(
                " {label}, stopped, could not be removed before it was installed again ({e}), so it was not started again: `enclos sandbox start {name}` starts it."
            ));
        }
        LeftAsItIs::RemovedUnrecorded(e) => {
            reason.push_str(&format!(
                "; {label} was removed and not installed again: the audit entry of its removal could not be closed ({e})"
            ));
            said.push_str(&format!(
                " {label}, stopped, was removed, then the audit entry of its removal could not be closed ({e}), so it was not installed again: `enclos sandbox start {name}` installs it."
            ));
        }
    }
}

/// Says, in the audit `reason` and the error, one a put-back did not
/// install again, and why: one the manager refused may be installed in
/// part; one it was not asked to install is as it was. The sandbox is said
/// recorded failed only when `recorded_failed`, the put-back having written
/// that to its record.
fn not_installed_again(
    n: &NotPutBack,
    name: &SandboxName,
    recorded_failed: bool,
    reason: &mut String,
    said: &mut String,
) {
    let (label, why) = (&n.label, &n.why);
    reason.push_str(&format!("; {label} was not installed again ({why})"));
    let recorded = match recorded_failed {
        true => ", and the sandbox is recorded failed",
        false => "",
    };
    match (n.declared, n.asked) {
        // Step 6 removed it and nothing builds it again: the person is
        // told, as `sandbox start` installs what the runtime declares now.
        (false, _) => said.push_str(&format!(
            " {label}, which step 6 removed, was not installed again ({why}){recorded}: enclos cannot put it back, and `enclos sandbox start {name}` installs the services the runtime declares now, without it."
        )),
        (true, true) => said.push_str(&format!(
            " {label} could not be installed again ({why}): it was left as it is, maybe installed in part, beside those installed again{recorded}: `enclos sandbox start {name}` replaces it."
        )),
        (true, false) => said.push_str(&format!(
            " {label} was not installed again ({why}): the service manager was not asked to install it, so it is as it was, beside those installed again{recorded}: `enclos sandbox start {name}` installs it."
        )),
    }
}

impl Engine {
    /// Records the sandbox failed after a failed step 6 whose put-back left
    /// services it ran missing or in doubt, `why`, and recorded nothing
    /// itself, under `lock`, as awaiting a whole start
    /// ([`not_all_put_back`]): when the record still says running, the
    /// state step 6 began from, or says failed for another reason, such as
    /// a service's `launch` that failed meanwhile, which puts nothing back.
    /// One the put-back recorded so already stays as it is; a stopped
    /// sandbox is another command's and stands. Recorded failed with
    /// services of it installed, the sandbox is refused by the next update
    /// until they are put back as a whole ([`refuse_partly_started`]), and
    /// no session's start records it running over that
    /// ([`awaits_repair`]).
    fn mark_failed_holding(&self, lock: &StateLock, name: &SandboxName, why: &str) -> Marked {
        let mut record = match self.state.get(name) {
            Ok(Some(record)) => record,
            Ok(None) => return Marked::Left,
            Err(e) => return Marked::NotWritten(e.to_string()),
        };
        let why = match &record.state {
            _ if awaits_repair(&record.state) => return Marked::Already,
            SandboxState::Running => why.to_owned(),
            // What it said stays in what it says now.
            SandboxState::Failed { reason } => format!("{why}; failed before: {reason}"),
            _ => return Marked::Left,
        };
        record.state = not_all_put_back(&why);
        match self.state.put(lock, &record) {
            Ok(()) => Marked::Recorded,
            Err(e) => Marked::NotWritten(e.to_string()),
        }
    }

    /// Says what a failed step 6 that removed the sandbox's namespace
    /// holder, or failed at its stop, may have left behind, whatever the
    /// put-back did and whoever installed a namespace holder since: the
    /// sessions recorded open that started before step 6 ended (`before`),
    /// any of which may have joined the old network namespace and stays
    /// there ([`left_in_old_namespace`]). A session that started after it
    /// joined no namespace holder step 6 removed.
    fn say_old_namespace(
        &self,
        name: &SandboxName,
        stops: &Stops,
        before: crate::model::Timestamp,
        reason: &mut String,
        said: &mut String,
    ) {
        let Ok(holder) = self.label(name, Unit::Holder) else {
            return;
        };
        let removed = stops.done.contains(&holder);
        if !removed && stops.failed.as_ref() != Some(&holder) {
            return;
        }
        let open = self.state.sessions(name, true).map(|open| {
            open.into_iter()
                .filter(|s| s.started_at <= before)
                .map(|s| s.id)
                .collect::<Vec<_>>()
        });
        let open = open.as_deref().map_err(ToString::to_string);
        left_in_old_namespace(&holder, removed, open, name, reason, said);
    }
}

/// Says, in the audit `reason` and the error, that step 6 removed the
/// namespace holder `holder`, or, not `removed`, failed at its stop, which
/// may have ended it, and the sessions recorded open before then (`ids`),
/// or why they could not be read. A session that joined its network
/// namespace stays there, cut off from the proxy (ADR 0039), whichever
/// namespace holder runs now and whoever installed it, which a put-back
/// cannot change. Whether each still runs, and which namespace it is in, is
/// not checked, and is said so. None recorded open, nothing is said: no
/// session is known split from the sandbox.
pub(super) fn left_in_old_namespace(
    holder: &ServiceLabel,
    removed: bool,
    ids: std::result::Result<&[crate::model::session::SessionId], String>,
    name: &SandboxName,
    reason: &mut String,
    said: &mut String,
) {
    let ended = match removed {
        true => format!("removed the namespace holder {holder}"),
        false => {
            format!("failed at the stop of the namespace holder {holder}, which may have ended it")
        }
    };
    let ids = match ids {
        Ok([]) => return,
        Ok(ids) => ids,
        Err(why) => {
            reason.push_str(&format!(
                "; {ended}; which sessions may be left in its network namespace could not be read ({why})"
            ));
            said.push_str(&format!(
                " The update {ended}: a session that had joined its network namespace stays there, cut off from the proxy, whichever namespace holder runs now (ADR 0039), and which sessions are recorded open could not be read ({why}): `enclos sandbox stop {name}` then `enclos sandbox start {name}` puts the sandbox in one namespace again."
            ));
            return;
        }
    };
    let (sessions, were, them) = match ids.len() {
        1 => ("session", "was", "it"),
        _ => ("sessions", "were", "them"),
    };
    let ids = ids
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    reason.push_str(&format!(
        "; {ended}; {sessions} {ids}, recorded open before then, may be left in its network namespace"
    ));
    said.push_str(&format!(
        " The update {ended}: a session that had joined its network namespace stays there, cut off from the proxy, whichever namespace holder runs now and whoever installed it (ADR 0039). {} {ids} {were} recorded open before then; whether each still runs, and which namespace it is in, was not checked: end {them}, or run `enclos sandbox stop {name}` then `enclos sandbox start {name}`.",
        capitalized(sessions)
    ));
}

/// `word` with its first letter in capitals.
fn capitalized(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// Says that step 6 stopped `labels`, as its own removal recorded, and that
/// another command installed each again before the update looked: the stop
/// was done, and what is installed now is that command's.
fn reinstalled_since(labels: &[ServiceLabel], reason: &mut String, said: &mut String) {
    if labels.is_empty() {
        return;
    }
    let list = listed(labels);
    reason.push_str(&format!(
        "; stopped {list}, installed again since by another command"
    ));
    said.push_str(&format!(
        " The update stopped {list}, which a command that ran meanwhile installed again and which stays as it left it."
    ));
}

/// Says what a failed step 6's put-back left as it is ([`Restore`]):
/// those stopped before it that it removed, the one whose stop failed that
/// the manager reports running, and the one whose stop cannot be told.
fn left_as_they_are(restore: &Restore, name: &SandboxName, reason: &mut String, said: &mut String) {
    reinstalled_since(&restore.left.reinstalled, reason, said);
    let idle = &restore.left.removed_idle;
    if !idle.is_empty() {
        let list = listed(idle);
        let them = if idle.len() == 1 { "it" } else { "them" };
        reason.push_str(&format!("; removed {list}, stopped before the update"));
        said.push_str(&format!(
            " It also removed {list}, stopped before it began: `enclos sandbox start {name}` installs {them} again."
        ));
    }
    if let Some(label) = &restore.left.maybe_stopping {
        maybe_still_stopping(label, name, reason, said);
    }
    if let Some((label, e)) = &restore.unsure {
        reason.push_str(&format!("; {label} was left as it was ({e})"));
        said.push_str(&format!(
            " Whether the update stopped {label} could not be told ({e}), so it was left as it was: if it does not run, `enclos sandbox start {name}` starts it."
        ));
    }
}

/// Labels as a message lists them: `a, b`.
fn listed(labels: &[ServiceLabel]) -> String {
    labels
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// What step 9 of `runtime update` leaves of the sandbox's services, and what
/// its dry run and confirmation say it will: they are started again only when
/// they were `installed` and the sandbox `was_running` when the update began
/// and has not been `stopped` since (ADR 0074). A stopped sandbox stays
/// stopped with none installed, even with stray units installed before.
fn services_after(installed: bool, was_running: bool, stopped: bool) -> ServicesAfter {
    if installed && was_running && !stopped {
        ServicesAfter::StartedAgain
    } else if stopped {
        ServicesAfter::NotInstalled
    } else {
        ServicesAfter::NotInstalledRunning
    }
}

/// What `runtime update` would do with the sandbox as `observed`, under
/// policy version `policy`: what its question and its dry run say. Step 6
/// removes every service installed, a namespace holder alone included, so
/// the plan says so.
fn plan_update(name: &SandboxName, kind: RuntimeKind, policy: u32, observed: &Observed) -> Plan {
    let (installed, holder) = (observed.installed, observed.holder);
    let running = observed.state == SandboxState::Running;
    // Before the update, the sandbox is stopped exactly when it is not
    // running (`stopped_since` with the state just read).
    let after = services_after(installed, running, !running);
    let mut changes = Vec::new();
    if installed {
        changes.push(format!(
            "stop the services of sandbox {name} (its proxy, its namespace holder where the backend has one, and its runtime's services) and end its sessions"
        ));
    } else if holder && running {
        // Its namespace holder alone, as a first session installs it: step 6
        // stops it with the sessions that joined its network namespace.
        changes.push(format!(
            "stop the namespace holder of sandbox {name}, whose network namespace its sessions join, and end its sessions: it runs with no other service installed"
        ));
    } else if holder {
        changes.push(format!(
            "stop the namespace holder of sandbox {name}, still installed though the sandbox is stopped, and end its sessions"
        ));
    } else if running {
        // Recorded running with nothing installed: what `runtime install` or a
        // `connect` leaves. Calling that sandbox stopped (the wording before
        // F2) is wrong, and it is not left stopped either.
        changes.push(format!(
            "end the sessions of sandbox {name} and stop no service: it runs with none installed"
        ));
    } else {
        changes.push(format!(
            "stop no service of sandbox {name}: it is stopped already"
        ));
    }
    changes.push(format!(
        "run the {kind} updater in sandbox {name} under its active policy (v{policy})"
    ));
    changes.push(format!("record the version {kind} then reports"));
    // Step 9's decision (`services_after`): a sandbox recorded stopped with
    // stray units installed has them stopped and is not started again.
    changes.push(match after {
        // `StartedMeanwhile` is step 9's alone, seen after the updater ran.
        ServicesAfter::StartedAgain | ServicesAfter::StartedMeanwhile => {
            format!("start the services of sandbox {name} again")
        }
        ServicesAfter::NotInstalledRunning => {
            format!("leave sandbox {name} running with no service installed")
        }
        ServicesAfter::NotInstalled => {
            format!("keep sandbox {name} stopped with no service installed")
        }
        ServicesAfter::NotReconciled => unreachable!("only a step 9 that failed says so"),
    });
    Plan {
        changes,
        ..Plan::default()
    }
}

fn needs_confirmation(kind: RuntimeKind, name: &SandboxName, also: &[String]) -> Error {
    Error::NeedsConfirmation {
        what: format!(
            "installing {kind} in sandbox {name} together with {} other changes to its policy ({})",
            also.len(),
            also.join("; ")
        ),
    }
}
