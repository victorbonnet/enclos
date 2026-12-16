//! The engine's runtime calls: install a runtime in a sandbox (design §9
//! "Runtime adapter"). What the install puts beside the home is in
//! `staging.rs`, and a runtime's agents are in `agents.rs`. Logging it in is
//! the runtime's own command, through `enclos connect` (ADR 0024).

use std::cell::RefCell;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags};
use rustix::io::Errno;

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
use crate::error::{Error, Result};
use crate::ids::new_id;
use crate::model::audit::{Actor, Outcome};
use crate::model::count;
use crate::model::now;
use crate::model::plan::{Confirm, Plan, Planned};
use crate::model::policy::{PolicyInputs, PolicyVersion};
use crate::model::runtime::{RuntimeKind, RuntimeVersion};
use crate::model::sandbox::{BackendKind, SandboxName, SandboxRecord, SandboxState};
use crate::model::session::SessionKind;
use crate::policy::file::PolicyFile;
use crate::runtime::{
    FreshDefaults, FreshSettings, HomePath, RuntimeAdapter, SandboxCommand, adapter,
};
use crate::service::{RunState, ServiceError, ServiceLabel, ServiceStatus};
use crate::state::{StateLock, StateStore};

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
    /// After a fresh install, what enclos read, once the installer ran, of
    /// the default the settings it created set, when that is not the value
    /// it created them with, or when it could not be read: kept as it is,
    /// never written back, and said. None when it was read and still holds,
    /// and after any other install. A point-in-time reading: later writes
    /// to the home are not enclos's.
    pub fresh_default: Option<FreshDefaultSeen>,
    /// After a failed fresh install, the fresh-install record saying that
    /// enclos created the runtime's initial settings in the home: they stay,
    /// whatever the installer did to them, and the next install runs the
    /// installer again without creating or changing them. None otherwise.
    pub record_left: Option<PathBuf>,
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

/// What a fresh install read of the default its settings set, when it did
/// not read that default in force ([`InstallEnd::fresh_default`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreshDefaultSeen {
    /// Read, and set to another value or not set at all: names the setting
    /// and what it holds ([`FreshDefaults::Kept`], [`FreshDefaults::Absent`]).
    NotInForce(String),
    /// Could not be read: enclos cannot say whether it still holds, and
    /// does not say that it does not. Names the setting and why.
    Unreadable(String),
}

impl InstallEnd {
    /// What [`InstallEnd::fresh_default`] read when the default was not in
    /// force: None when it was, when it could not be read, or otherwise.
    pub fn kept(&self) -> Option<&str> {
        match &self.fresh_default {
            Some(FreshDefaultSeen::NotInForce(what)) => Some(what),
            _ => None,
        }
    }

    /// Why [`InstallEnd::fresh_default`] could not be read, if it could not.
    pub fn unread(&self) -> Option<&str> {
        match &self.fresh_default {
            Some(FreshDefaultSeen::Unreadable(why)) => Some(why),
            _ => None,
        }
    }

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

    /// Whether the installer ended by timeout or signal, leaving the sandbox's
    /// state unknown.
    pub fn is_interrupted(&self) -> bool {
        self.stopped_after.is_some() || self.end.signal.is_some()
    }

    /// What [`InstallEnd::record_left`] means for the next install, as a
    /// person reads it: None when no record was left.
    pub fn record_left_note(&self, name: &SandboxName) -> Option<String> {
        self.record_left.as_deref().map(|path| {
            if self.is_interrupted() {
                created_record_left_note_stopped(self.kind, path)
            } else {
                created_record_left_note(name, self.kind, path)
            }
        })
    }
}

/// Supported recovery guidance after an interrupted or unknown runtime
/// installation: leaves the existing sandbox untouched, never removes it,
/// never suggests `--yes`, and gives the exact commands to inspect the old
/// sandbox's backend and policy and start fresh in a new, uniquely named
/// sandbox. Also states that for a reinstall or update of a sandbox with
/// existing agents, a new sandbox is not a replacement and restore is
/// designed separately.
pub fn interrupted_install_guidance(name: &SandboxName, kind: RuntimeKind) -> String {
    interrupted_install_guidance_for(name, &kind.to_string())
}

fn interrupted_install_guidance_for(name: &SandboxName, runtime_label: &str) -> String {
    format!(
        "Leave sandbox {name} untouched and do not remove it. To start fresh in a new sandbox instead, first inspect sandbox {name}'s backend and policy with `enclos sandbox show {name}` and `enclos policy show {name}` so you can rechoose them explicitly; a new sandbox carries over none of {name}'s policy, secrets, or files. Then create a uniquely named sandbox and install {runtime_label} there: `enclos sandbox create <new-sandbox> --template <template>` (add `--backend <backend>` if not using the default backend), then `enclos runtime install {runtime_label} --sandbox <new-sandbox>`. If sandbox {name} already had a runtime or agents (such as an interrupted reinstall or update), a new sandbox is not a replacement for it; restoring an existing sandbox is designed separately."
    )
}

fn interrupted_install_message(name: &SandboxName, kind: RuntimeKind) -> String {
    interrupted_install_message_for(name, &kind.to_string())
}

fn interrupted_install_message_for(name: &SandboxName, runtime_label: &str) -> String {
    format!(
        "an earlier runtime install in sandbox {name} was interrupted or did not finish cleanly, so enclos cannot tell what state sandbox {name} is in. Nothing was changed. {}",
        interrupted_install_guidance_for(name, runtime_label)
    )
}

/// Says that a failed install kept the `created` fresh-install record at
/// `path`, and the settings it says enclos created, and what the next
/// install of `kind` does with them.
fn created_record_left_note(name: &SandboxName, kind: RuntimeKind, path: &Path) -> String {
    format!(
        "{kind}'s initial settings, which enclos created in the sandbox home before the installer ran, stay as the installer left them, with the fresh-install record {} that says enclos created them: the next `enclos runtime install {kind} --sandbox {name}` runs the installer again without creating or changing them",
        path.display()
    )
}

/// Says that an interrupted or uncertain install kept the `created`
/// fresh-install record at `path` and the settings it says enclos created,
/// without promising an in-place retry in the same sandbox.
fn created_record_left_note_stopped(kind: RuntimeKind, path: &Path) -> String {
    format!(
        "{kind}'s initial settings, which enclos created in the sandbox home before the installer ran, stay as the installer left them, with the fresh-install record {} that says enclos created them",
        path.display()
    )
}

/// What a failed install whose end could not be recorded, for `undo_err`,
/// leaves: a first install allowed nothing before its runtime was recorded,
/// and a reinstall's runtime stays recorded with its own destinations.
fn cleanup_left(name: &SandboxName, kind: RuntimeKind, undo_err: &Error) -> String {
    format!(
        "enclos could not finish ending the {kind} install in sandbox {name} ({undo_err}). A first install allows no destination before its runtime is recorded, so none was allowed for this one; a runtime recorded before keeps its own"
    )
}

/// Once the install's end was recorded, which policy is in force: one with
/// nothing this install allowed when no runtime is recorded, or the
/// recorded runtime's; nothing when it could not be, which its error says.
fn without_destinations(kind: RuntimeKind, ended: Option<(u32, Option<RuntimeKind>)>) -> String {
    match ended {
        Some((policy, None)) => {
            format!(
                ", and policy v{policy} is in force, with nothing this install allowed for {kind}"
            )
        }
        Some((policy, Some(kept))) => format!(
            "; {kept} stays recorded as installed, under policy v{policy} with its destinations"
        ),
        None => String::new(),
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

/// `error` of an update that a preview was confirmed for and that ended
/// with nothing changed, told apart from one that may have changed
/// something; what already says so stays.
fn not_started(error: Error) -> Error {
    match error {
        Error::UpdatePreviewChanged { .. } | Error::UpdateCancelled { .. } => error,
        error => Error::UpdateNotStarted {
            error: Box::new(error),
        },
    }
}

/// What `runtime update` read of the sandbox when it showed its plan
/// ([`Engine::update_plan`]): the runtime and the active policy version the
/// plan names, the state, the services installed (a namespace holder
/// alone included) and the sessions open, which say what the update
/// interrupts, all of one sandbox instance. A confirmed update given it
/// ([`Engine::update_runtime_confirmed`]) reads them again in its update
/// turn and changes nothing unless they are the same, so the person
/// authorizes the interruption they were shown and no other. Sessions are
/// told apart by their ids, which are never reused, so a stop and a start
/// in between that leave the same state are seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateSeen {
    /// The sandbox's instance: one removed and created again is another.
    instance: String,
    kind: RuntimeKind,
    policy: u32,
    state: SandboxState,
    services: Vec<ServiceLabel>,
    sessions: Vec<crate::model::session::SessionId>,
}

impl UpdateSeen {
    /// A digest of this reading, the same
    /// in every process that reads the same: what the mobile app's bridge
    /// hands the process that runs the update, which reads the sandbox
    /// again and compares ([`Engine::update_runtime_previewed`]). Each part
    /// is written with its length, so no two readings share their bytes.
    fn digest(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut sha = Sha256::new();
        let mut part = |bytes: &[u8]| {
            sha.update((bytes.len() as u64).to_be_bytes());
            sha.update(bytes);
        };
        part(self.instance.as_bytes());
        part(self.kind.as_str().as_bytes());
        part(&self.policy.to_be_bytes());
        match &self.state {
            SandboxState::Created => part(b"created"),
            SandboxState::Running => part(b"running"),
            SandboxState::Stopped => part(b"stopped"),
            SandboxState::Failed { reason } => {
                part(b"failed");
                part(reason.as_bytes());
            }
        }
        part(&(self.services.len() as u64).to_be_bytes());
        for service in &self.services {
            part(service.as_str().as_bytes());
        }
        part(&(self.sessions.len() as u64).to_be_bytes());
        for session in &self.sessions {
            part(&session.0.to_be_bytes());
        }
        sha.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// What `runtime update` would say and interrupt in one sandbox, read once
/// for a host caller to show ([`Engine::preview_runtime_update`]), and
/// what it was read from: the install that read it (its data folder, as
/// spelled), the sandbox and its instance, which a sandbox removed and
/// created again under the same name does not share, and [`UpdateSeen`].
///
/// It is a reading: nothing is held while the person decides, and dropping
/// it is declining. An update is held to it by its [`UpdatePreview::digest`]
/// ([`Engine::update_runtime_previewed`]), which reads the sandbox again.
/// [`Engine::check_runtime_update_preview`] says whether the sandbox is
/// still as it was read, and no more than that: the check holds no turn or
/// lock once it returns, so a start, a stop, a session or a policy change
/// may follow it. It cannot be made or changed outside the engine.
///
/// Reading a preview and checking one, whatever they answer, change no
/// sandbox record, policy, service, session, update mark, update log or
/// audit entry, and start no updater. They are not free of effects all
/// the same: as `runtime update`'s own reads do, they take and let go of
/// the sandbox's lifecycle and update turns, whose lock files that may
/// create, and they ask the host's service manager which of the
/// sandbox's services are installed, which may run its own command.
#[derive(Debug)]
pub struct UpdatePreview {
    install: PathBuf,
    sandbox: SandboxName,
    instance: String,
    plan: Plan,
    preflight: UpdatePreflight,
    seen: UpdateSeen,
}

impl UpdatePreview {
    /// The sandbox the preview was read from.
    pub fn sandbox(&self) -> &SandboxName {
        &self.sandbox
    }

    /// What the update would change, as `runtime update`'s question says it.
    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// What `runtime update` says before it asks: the runtime, the policy's
    /// missing destinations, the kept release and the running work, which
    /// are said and not checked again.
    pub fn preflight(&self) -> &UpdatePreflight {
        &self.preflight
    }

    /// What [`Engine::update_runtime_previewed`] holds an update to: a
    /// digest of the sandbox as it was read, its instance included.
    pub fn digest(&self) -> String {
        self.seen.digest()
    }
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
    /// Whether the sandbox has no runtime recorded: the installer then runs
    /// under the active policy as it is, and the runtime's destinations come
    /// only once it is recorded.
    first: bool,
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
    /// Durable identity of the sandbox instance being installed into.
    instance_id: String,
    /// What a first install does about the runtime's fresh settings
    /// ([`RuntimeAdapter::fresh_settings`]).
    fresh: FreshPlan,
    /// On a reinstall of a runtime with fresh settings: a `created` record
    /// of this sandbox instance and runtime, which an earlier install that
    /// recorded the runtime could not remove. This install removes it once
    /// it records the runtime, while it still holds these bytes. Any other
    /// record a reinstall finds is left as it is.
    leftover: Option<FreshInstallRecord>,
}

/// What an install does about its runtime's fresh settings.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FreshPlan {
    /// Nothing: a reinstall, a runtime with none, or a home that already
    /// has their folder, whatever it holds. No fresh-install record is
    /// read, written or removed.
    None,
    /// Create them, before the installer runs: no runtime is recorded,
    /// nothing is at their folder, and no fresh-install record is there.
    Create(FreshSettings),
    /// An earlier attempt on this sandbox instance created them and
    /// recorded that (`created`), as the record read at planning says: run
    /// the installer again, and create or change nothing. Once the runtime
    /// is recorded, that record, and only while it still holds those
    /// bytes, is removed.
    Created(FreshSettings, FreshInstallRecord),
}

impl FreshPlan {
    fn settings(&self) -> Option<FreshSettings> {
        match self {
            FreshPlan::None => None,
            FreshPlan::Create(s) | FreshPlan::Created(s, _) => Some(*s),
        }
    }

    /// Whether this plan, made before the install took its locks, still
    /// holds at `now`, re-read under the state lock. What this attempt just
    /// created is the `created` record carrying its `attempt_id`; anything
    /// else must be exactly what was planned, or the install may run
    /// without the default it was to set, and say nothing about it.
    fn still_holds(&self, now: &FreshPlan, attempt_id: &str) -> bool {
        match (self, now) {
            (FreshPlan::None, FreshPlan::None) => true,
            (FreshPlan::Create(_), FreshPlan::Created(_, record)) => {
                record.attempt_id == attempt_id
            }
            (FreshPlan::Created(_, before), FreshPlan::Created(_, now)) => before == now,
            _ => false,
        }
    }
}

/// Phase of the fresh-install record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FreshInstallPhase {
    /// Written, synced, before enclos creates anything in the home. Left
    /// behind, it says only that enclos may have begun creating the
    /// settings, not what it created nor what is there: every later install
    /// refuses it until a person inspects the home and removes it.
    Intent,
    /// Written, synced, only once enclos made the settings' folder and file
    /// in a staging folder of its own, moved that folder into the home
    /// without replacing anything, synced it, and then found, through the
    /// descriptors it made them with and without following a link, that
    /// the home's entry is that folder holding that file alone, with those
    /// bytes. It says nothing of who wrote what is there since. A later
    /// install of the same runtime in the same sandbox instance syncs it
    /// again, then runs the installer again and creates nothing.
    Created,
}

impl FreshInstallPhase {
    fn as_str(self) -> &'static str {
        match self {
            FreshInstallPhase::Intent => "intent",
            FreshInstallPhase::Created => "created",
        }
    }
}

/// The fresh-install record, in the sandbox's folder beside its home, which
/// the sandbox cannot write: bound to the sandbox instance, the runtime and
/// the attempt that wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FreshInstallRecord {
    pub(super) runtime: RuntimeKind,
    pub(super) instance_id: String,
    pub(super) attempt_id: String,
    pub(super) phase: FreshInstallPhase,
}

impl FreshInstallRecord {
    pub(super) fn format(&self) -> String {
        format!(
            "v3\nruntime={}\ninstance={}\nattempt={}\nphase={}\n",
            self.runtime,
            self.instance_id,
            self.attempt_id,
            self.phase.as_str(),
        )
    }

    /// The record `bytes` hold, only when they are exactly what
    /// [`FreshInstallRecord::format`] writes: anything else, an earlier
    /// format included, is not read as one.
    fn parse(bytes: &[u8]) -> Option<FreshInstallRecord> {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut lines = text.strip_suffix('\n')?.split('\n');
        if lines.next()? != "v3" {
            return None;
        }
        let mut field = |key: &str| -> Option<String> {
            let value = lines.next()?.strip_prefix(key)?.strip_prefix('=')?;
            (!value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic()))
                .then(|| value.to_owned())
        };
        let record = FreshInstallRecord {
            runtime: field("runtime")?.parse().ok()?,
            instance_id: field("instance")?,
            attempt_id: field("attempt")?,
            phase: match field("phase")?.as_str() {
                "intent" => FreshInstallPhase::Intent,
                "created" => FreshInstallPhase::Created,
                _ => return None,
            },
        };
        // Exactly what `format` writes, and nothing after it.
        (record.format().as_bytes() == bytes).then_some(record)
    }
}

/// What every install's command writes in the home, without replacing
/// anything, only once the installer itself exited 0
/// ([`Engine::stage_install`]): a file named for the attempt, holding a
/// nonce given to that attempt's command alone. Without it the install
/// records nothing, whatever the session's exit status, so a backend's
/// wrapper that exits 0 without running enclos's install script does not
/// record a runtime. That is all it is evidence of: the nonce is in the
/// command the backend runs and the file is in the sandbox-writable home,
/// so anything that can read that command or write the home could write
/// it too. It does not attest that the installer ran against such code,
/// and says nothing of who wrote anything else in the home.
pub(super) struct InstallerReceipt {
    /// Its file's name in the sandbox home.
    pub(super) file_name: String,
    pub(super) nonce: String,
}

/// Each step of creating a fresh install's settings and of writing its
/// record, which the tests' [`FreshInstallOps`] can fail, or act before, as
/// another writer would.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FreshStep {
    /// Writing the `intent` record's temporary file, before it is moved to
    /// the record's name, which replaces nothing.
    RecordIntent,
    /// Writing the `created` record's temporary file, before the `intent`
    /// record is taken aside and it is moved in its place.
    RecordCreated,
    /// Taking the record aside, to an attempt-owned name, before checking
    /// it is the one enclos expects and replacing or removing it.
    RecordClaim,
    /// Making the staging folder in the sandbox's folder.
    Folder,
    /// Opening that folder, once made.
    OpenFolder,
    /// Creating the settings' file in that folder, with `O_EXCL`, and
    /// writing it.
    Temp,
    /// Syncing that file.
    SyncTemp,
    /// Syncing the staging folder.
    SyncFolder,
    /// Moving the staging folder into the home as the settings' folder,
    /// which replaces nothing.
    Publish,
    /// Syncing the home, which now holds the folder.
    SyncHome,
    /// Checking, through the descriptors enclos made them with, that the
    /// home's entry is that folder, holding that file alone, with those
    /// bytes.
    Verify,
}

/// Why creating a fresh install's settings stopped.
enum NotCreated {
    /// Before anything was put at the settings' folder in the home: what is
    /// there is not enclos's.
    Nothing(String),
    /// Once enclos's folder may be in the home: what is there now is not
    /// known.
    Unknown(String),
}

/// Exclusive per-sandbox install lock held across all phases of a runtime
/// install to serialize overlapping installs and block concurrent removal.
struct InstallLock {
    _file: File,
}

impl Engine {
    /// The runtime installed in the sandbox.
    pub(super) fn runtime_of(&self, name: &SandboxName) -> Result<RuntimeKind> {
        let record = self.state.get(name)?.ok_or_else(|| Error::NoSuchSandbox {
            name: name.to_string(),
        })?;
        record.runtime.ok_or_else(|| Error::Session {
            what: format!(
                "sandbox {name} has no runtime yet. Install one with `enclos runtime install <runtime> --sandbox {name}`, where <runtime> is one of: {}",
                RuntimeKind::ALL.map(RuntimeKind::as_str).join(", ")
            ),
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
        self.install_runtime_inner(
            by,
            name,
            runtime,
            confirm,
            limit,
            &mut FreshInstallOps::real(),
        )
    }

    #[cfg(test)]
    pub(super) fn install_runtime_with_ops(
        &self,
        by: &Actor,
        name: &SandboxName,
        runtime: &dyn RuntimeAdapter,
        confirm: Confirm,
        ops: &mut FreshInstallOps,
    ) -> Result<Planned<InstallEnd>> {
        self.install_runtime_inner(by, name, runtime, confirm, None, ops)
    }

    fn install_runtime_inner(
        &self,
        by: &Actor,
        name: &SandboxName,
        runtime: &dyn RuntimeAdapter,
        confirm: Confirm,
        limit: Option<Duration>,
        ops: &mut FreshInstallOps,
    ) -> Result<Planned<InstallEnd>> {
        let deadline = limit.map(|limit| Instant::now() + limit);
        let kind = runtime.kind();
        if confirm == Confirm::DryRun {
            if self.install_in_progress(name)? {
                return Err(Error::Session {
                    what: format!(
                        "another runtime install is already in progress for sandbox {name}; wait for it to finish before installing again"
                    ),
                });
            }
            let plan = self.plan_install(name, runtime)?;
            return Ok(Planned::DryRun(plan.describe(name, runtime)));
        }
        // Verify the sandbox exists before creating or locking files in its folder.
        if self.state.get(name)?.is_none() {
            return Err(Error::NoSuchSandbox {
                name: name.to_string(),
            });
        }
        if !self.install_in_progress(name)? {
            self.check_interrupted_install(name, Some(kind))?;
        }
        let _install_lock = self.acquire_install_lock(name)?;
        self.check_interrupted_install(name, Some(kind))?;
        // A runtime's layer an interrupted install of an earlier enclos
        // left in force is taken back before anything else.
        self.recover_interrupted_install(by, name)?;
        let plan = self.plan_install(name, runtime)?;
        let expected_instance_id = plan.instance_id.clone();
        if confirm == Confirm::Ask && !plan.also.is_empty() {
            return Err(needs_confirmation(kind, name, &plan.also));
        }
        let fresh = plan.fresh;
        // Every install names its attempt now: the receipt its command
        // leaves once the installer itself exited 0, which a wrapper that
        // exits 0 without running it does not, whether or not it creates
        // fresh settings; and, for one that does, its records.
        let named = |e: std::io::Error| Error::Session {
            what: format!("cannot name install attempt for sandbox {name}: {e}"),
        };
        let attempt_id = new_id().map_err(named)?;
        let receipt = InstallerReceipt {
            file_name: format!(".enclos-installer-{attempt_id}"),
            nonce: new_id().map_err(named)?,
        };
        // Outside the lock: a download takes long and changes no state. The
        // installer lands beside the home, where the sandbox cannot write.
        let (command, sha256) = self.stage_install(name, runtime, Some(&receipt))?;
        let command = ops.installer_command(command);
        let target = format!("{name} {kind}");
        // The settings are created before the installer runs, and before
        // its destinations are allowed: the installer, and anything else,
        // writes over them afterwards as it does over any settings, and
        // enclos never writes into them again.
        if let FreshPlan::Create(settings) = fresh {
            self.create_fresh_settings(
                by,
                name,
                kind,
                &expected_instance_id,
                &attempt_id,
                settings,
                ops,
            )?;
        }
        // Whether this first phase's policy save committed, which an error
        // closing its audit entry afterwards does not undo.
        let mut committed = false;
        // Whether the fresh decision no longer held under the lock: what it
        // says of the record relies on the plan, which is what changed.
        let mut stale_home = false;
        let phase_one = self.write(
            by,
            "runtime install",
            Some(target.clone()),
            |v: &PolicyVersion| format!("policy v{}, installer sha256 {sha256}", v.version),
            |lock| {
                let record = self.verify_sandbox_instance(name, kind, &expected_instance_id)?;
                // Checked again under the lock: the policy may have changed.
                let plan = self.plan_install(name, runtime)?;
                if confirm == Confirm::Ask && !plan.also.is_empty() {
                    return Err(needs_confirmation(kind, name, &plan.also));
                }
                // The fresh decision was frozen outside this lock: if the
                // home changed since, recording the runtime as installed
                // would say nothing of the default this install was to set,
                // or set none at all.
                if !fresh.still_holds(&plan.fresh, &attempt_id) {
                    stale_home = true;
                    return Err(Error::Session {
                        what: format!(
                            "the home of sandbox {name} is not what this install planned around {kind}'s settings, so enclos cannot say whether that first install's default is in force, and does not set it now; nothing was recorded as installed. Run `enclos runtime install {kind} --sandbox {name}` again, which plans again from what is there now"
                        ),
                    });
                }
                // With no runtime recorded, nothing is allowed for the
                // installer: the sandbox's one proxy cannot hold a
                // destination to the installer alone, nor take it back
                // from a connection already open, nor bound it to this
                // attempt if enclos dies. So the policy is resolved without
                // the runtime's layer: only the other changes the plan
                // listed, and the person confirmed, are saved, as they
                // stay after a failed install too. The runtime's
                // destinations come with the runtime once it is recorded
                // ([`Engine::resolve_with_runtime`]). A reinstall: the
                // runtime is recorded, and its destinations are its own.
                let layer = record.runtime.map(|_| kind);
                let version =
                    self.save_policy_for_runtime(lock, by, name, &plan.overrides, layer)?;
                committed = true;
                Ok(version)
            },
        );
        match phase_one {
            Ok(_) => {}
            // The fresh decision no longer held: the error already says what
            // is at the home, which the plan it would name no longer does.
            Err(e) if stale_home => return Err(e),
            // A reinstall's policy was committed, then the audit entry could
            // not be closed: nothing ran in the home, so the policy is
            // resolved again with the runtime recorded, and the end said.
            Err(e) if committed => {
                let e = self.with_created_note(name, kind, &fresh, e);
                return Err(self.undo_install_after(by, name, kind, &expected_instance_id, e));
            }
            Err(e) => return Err(self.with_created_note(name, kind, &fresh, e)),
        }
        ops.after_prepare(self, name)?;
        let mut spawned = false;
        let mut marker_id = None;
        let ran = self.run_in_sandbox_for_install(
            by,
            name,
            command,
            "runtime installer",
            deadline,
            |_, record| {
                if record.instance_id != expected_instance_id {
                    return Err(Error::Session {
                        what: format!(
                            "sandbox {name} was recreated as a different instance while installing {kind}; stopping without attaching state to the new instance"
                        ),
                    });
                }
                ops.before_spawn(self, name)?;
                marker_id = Some(self.write_install_in_progress(
                    name,
                    kind,
                    &expected_instance_id,
                    &attempt_id,
                )?);
                Ok(())
            },
            &mut spawned,
        );
        let (end, timed_out) = match ran {
            Ok(ran) => ran,
            Err(e) => {
                if spawned {
                    self.discard_installer_receipt(name, &receipt, ops);
                } else if let Some(id) = marker_id {
                    self.clear_install_in_progress(name, id);
                }
                let e = if spawned {
                    let e = self.with_created_note_stopped(name, kind, &fresh, e);
                    let what = format!("{e}. {}", interrupted_install_guidance(name, kind));
                    Error::WithContext {
                        what,
                        error: Box::new(e),
                    }
                } else {
                    self.with_created_note(name, kind, &fresh, e)
                };
                return Err(self.undo_install_after(by, name, kind, &expected_instance_id, e));
            }
        };
        // Told to end, it failed, even if it then exited 0: it may have
        // trapped TERM and stopped halfway.
        let stopped_after = limit.filter(|_| timed_out);
        let interrupted = stopped_after.is_some() || end.signal.is_some();
        if end.exit != 0 || interrupted {
            if !interrupted && let Some(id) = marker_id {
                self.clear_install_in_progress(name, id);
            }
            let mut failed = InstallEnd {
                kind,
                end,
                installed: false,
                recorded: None,
                policy: 0,
                login: runtime.login(),
                stopped_after,
                version: None,
                fresh_default: None,
                record_left: fresh.settings().map(|_| self.fresh_install_record(name)),
            };
            // Told to end after it exited 0, it may have written its receipt.
            self.discard_installer_receipt(name, &receipt, ops);
            let why = format!("the installer {}", failed.ended());
            return match self.undo_install(by, name, kind, &expected_instance_id, &why) {
                Ok((policy, recorded)) => {
                    (failed.policy, failed.recorded) = (policy, recorded);
                    Ok(Planned::Done(failed))
                }
                // The failure, and the settings it kept, are said with the
                // cleanup's, not lost to it.
                Err(undo_err) => {
                    let e = Error::Session {
                        what: if interrupted {
                            format!(
                                "{why} in sandbox {name}. Nothing was recorded as installed. {}",
                                interrupted_install_guidance(name, kind)
                            )
                        } else {
                            format!("{why} in sandbox {name}. Nothing was recorded as installed")
                        },
                    };
                    let e = if interrupted {
                        self.with_created_note_stopped(name, kind, &fresh, e)
                    } else {
                        self.with_created_note(name, kind, &fresh, e)
                    };
                    Err(Error::CleanupFailed {
                        error: Box::new(e),
                        left: cleanup_left(name, kind, &undo_err),
                    })
                }
            };
        }
        // The session exited 0. That alone does not show that the installer
        // ran: the backend's wrapper may exit 0 without running enclos's
        // install script. The receipt that script writes only once the
        // installer itself exited 0, holding the nonce this attempt gave
        // its command, tells that script's run apart from such a wrapper's,
        // and nothing more: not against code that can read the command or
        // write the home, and not who wrote the runtime's settings.
        ops.after_installer_exit(self, name);
        if let Err(why) = self.take_installer_receipt(name, &receipt, ops) {
            let what = format!(
                "the {kind} installer session in sandbox {name} exited 0, but {why}, so enclos cannot tell whether the installer ran"
            );
            return Err(self.undo_install_saying(
                by,
                name,
                kind,
                &expected_instance_id,
                &what,
                |ended| {
                    let e = Error::Session {
                        what: format!(
                            "{what}. Nothing was recorded as installed{}. {}",
                            without_destinations(kind, ended),
                            interrupted_install_guidance(name, kind)
                        ),
                    };
                    self.with_created_note_stopped(name, kind, &fresh, e)
                },
            ));
        }
        // What the settings enclos created hold now, whoever wrote them
        // since: read and said, never written back.
        let fresh_default = fresh
            .settings()
            .and_then(|settings| self.fresh_default_not_in_force(name, runtime, settings));
        ops.after_installer(self, name)?;
        // The record this install removes once the runtime is recorded: its
        // own `created` one, the earlier attempt's it relied on, or one of
        // this instance and runtime an earlier install could not remove;
        // each only while it still holds the bytes it was written or read
        // with. Any other record, and any on an install that read none, is
        // left as it is.
        let consumed = match &fresh {
            FreshPlan::Create(_) => Some(FreshInstallRecord {
                runtime: kind,
                instance_id: expected_instance_id.clone(),
                attempt_id: attempt_id.clone(),
                phase: FreshInstallPhase::Created,
            }),
            FreshPlan::Created(_, record) => Some(record.clone()),
            FreshPlan::None => plan.leftover.clone(),
        };
        // Whether the runtime was recorded: until then, a failure is the
        // install's, which allowed nothing for a first install.
        let mut runtime_recorded = false;
        let installed = self.write(
            by,
            "runtime installed",
            Some(target),
            |_| match &fresh_default {
                Some(FreshDefaultSeen::NotInForce(what)) => format!(
                    "recorded; the default its fresh settings set is not in force, as {what}: kept as it is"
                ),
                Some(FreshDefaultSeen::Unreadable(why)) => format!(
                    "recorded; enclos could not read whether the default its fresh settings set is still in force ({why}), and does not say it is not"
                ),
                None => "recorded".to_owned(),
            },
            |lock| {
                let mut record = self.verify_sandbox_instance(name, kind, &expected_instance_id)?;
                record.runtime = Some(kind);
                ops.before_recording_runtime(self, name)?;
                self.state.put(lock, &record)?;
                runtime_recorded = true;
                // Recorded: a failure from here says so. The record is not
                // read again while a runtime is recorded.
                let cleared = match &consumed {
                    Some(record) => self.remove_fresh_record(name, record, &attempt_id, ops),
                    None => Ok(()),
                };
                // The runtime's destinations come now, with it: for a first
                // install, the policy is resolved with them for the first
                // time; a change made while the installer ran was resolved
                // without them, as it was not recorded yet.
                match (self.resolve_again(lock, by, name), cleared) {
                    (Ok(version), Ok(())) => Ok(version),
                    (Err(error), cleared) => Err(Error::FailedAfter {
                        error: Box::new(error),
                        done: format!(
                            "recording {kind} as installed in sandbox {name}; a policy change made while its installer ran was not resolved again with {kind}'s destinations, which the next change of the policy, such as `enclos policy edit {name}`, does{}",
                            match cleared {
                                Ok(()) => String::new(),
                                Err(left) => format!("; and {left}"),
                            }
                        ),
                    }),
                    (Ok(_), Err(error)) => {
                        let done = match ops.has_pending_policy(&*self.state, name) {
                            Ok(true) => format!(
                                "recording {kind} as installed in sandbox {name}, under a policy with {kind}'s destinations (including its pending policy change); its version was not asked. Once the cause is fixed, apply the pending policy with `enclos policy apply {name}` or discard it with `enclos policy discard {name}`, then running `enclos runtime install {kind} --sandbox {name}` again runs the installer again, removes the record, and asks the version"
                            ),
                            Ok(false) => format!(
                                "recording {kind} as installed in sandbox {name}, under a policy with {kind}'s destinations; its version was not asked. Once the cause is fixed, running `enclos runtime install {kind} --sandbox {name}` again runs the installer again, removes the record, and asks the version"
                            ),
                            Err(pending_err) => format!(
                                "recording {kind} as installed in sandbox {name}, under a policy with {kind}'s destinations; its version was not asked (and enclos could not check whether a policy change is pending: {pending_err}). Once the cause is fixed, if a policy change is pending, apply it with `enclos policy apply {name}` or discard it with `enclos policy discard {name}` first; then running `enclos runtime install {kind} --sandbox {name}` again runs the installer again, removes the record, and asks the version"
                            ),
                        };
                        Err(Error::FailedAfter {
                            error: Box::new(error),
                            done,
                        })
                    }
                }
            },
        );
        let version = match installed {
            Ok(version) => {
                if let Some(id) = marker_id {
                    self.clear_install_in_progress(name, id);
                }
                version
            }
            // Recorded, the runtime's destinations are its own: the error
            // says what was done. Not recorded, the install's end is
            // recorded with it, and nothing it allowed is in force.
            Err(e) => {
                return Err(match runtime_recorded {
                    true => {
                        if let Some(id) = marker_id {
                            self.clear_install_in_progress(name, id);
                        }
                        e
                    }
                    false => {
                        let e = self.with_created_note_stopped(name, kind, &fresh, e);
                        let what = format!("{e}. {}", interrupted_install_guidance(name, kind));
                        let e = Error::WithContext {
                            what,
                            error: Box::new(e),
                        };
                        self.undo_install_after(by, name, kind, &expected_instance_id, e)
                    }
                });
            }
        };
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
            fresh_default,
            record_left: None,
        }))
    }

    /// Read-only preflight for `enclos runtime update` (ADR 0074): checks the
    /// same preconditions as [`Engine::update_runtime`] and returns what text
    /// mode prints before the updater starts.
    pub fn update_preflight(&self, name: &SandboxName) -> Result<UpdatePreflight> {
        Ok(self.update_preflight_seen(name)?.0)
    }

    /// [`Engine::update_preflight`], and the sandbox as it read it
    /// ([`UpdateSeen`]), for [`Engine::preview_runtime_update`] to tell
    /// that its plan was read from the same sandbox.
    fn update_preflight_seen(&self, name: &SandboxName) -> Result<(UpdatePreflight, UpdateSeen)> {
        let record = self.record(name)?;
        self.check_interrupted_install(name, record.runtime)?;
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
        let (_, seen) = self.observe_for_update(name, kind, active.version.version)?;
        self.check_start_limits(name)?;
        let runtime = adapter(kind);
        let policy_missing = self.unreachable_destinations(name, runtime.as_ref())?;
        let release = match Releases::kept().of(self, runtime.as_ref(), now()) {
            Fact::Known(r) => Some(r),
            _ => None,
        };
        let running_work = self.running_work(name);
        let preflight = UpdatePreflight {
            kind,
            policy_missing,
            release,
            running_work,
        };
        Ok((preflight, seen))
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
        let record = self.record(name)?;
        let state = record.state;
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
            instance: record.instance_id,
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
        let record = self.record(name)?;
        self.check_interrupted_install(name, record.runtime)?;
        let kind = self.runtime_of(name)?;
        let runtime = adapter(kind);
        self.update_runtime_shown(by, name, runtime.as_ref(), Confirm::Yes, limit, Some(shown))
    }

    /// [`Engine::update_runtime_confirmed`] for the preview another process
    /// showed, told by its digest ([`UpdatePreview::digest`]): the mobile
    /// app's bridge shows the preview and runs the update in a process of
    /// its own. The sandbox is read again here and refused as
    /// [`Error::UpdatePreviewChanged`], with nothing changed, unless it
    /// reads the same; the update then holds itself to this reading in its
    /// update turn and again before it stops anything.
    pub fn update_runtime_previewed(
        &self,
        by: &Actor,
        name: &SandboxName,
        digest: &str,
        limit: Option<Duration>,
    ) -> Result<Planned<UpdateEnd>> {
        let record = self.record(name)?;
        self.check_interrupted_install(name, record.runtime)?;
        let kind = self.runtime_of(name)?;
        self.update_runtime_previewed_with(by, name, adapter(kind).as_ref(), digest, limit)
    }

    /// `update_runtime_previewed` against `runtime`, so tests can
    /// substitute an adapter whose updater is a stand-in.
    pub(crate) fn update_runtime_previewed_with(
        &self,
        by: &Actor,
        name: &SandboxName,
        runtime: &dyn RuntimeAdapter,
        digest: &str,
        limit: Option<Duration>,
    ) -> Result<Planned<UpdateEnd>> {
        // Refused as this reading is: nothing was asked of the sandbox yet.
        let (_, seen, _) = self.read_update_shown(name).map_err(not_started)?;
        if seen.digest() != digest {
            return Err(Error::UpdatePreviewChanged {
                what: format!(
                    "sandbox {name} changed after the update's preview was read (its runtime, its active policy, its state, its services, its open sessions, or the sandbox itself), so it was not updated and nothing was changed: the answer was to what was shown."
                ),
            });
        }
        let (ended, untouched) =
            self.update_runtime_told(by, name, runtime, Confirm::Yes, limit, Some(&seen));
        ended.map_err(|error| match untouched {
            true => not_started(error),
            false => error,
        })
    }

    /// Whether every service of `name` runs and keeps running: the service
    /// manager says each runs, as the same process for `settle`, before
    /// `limit` has passed. One that starts, fails and is started again does
    /// not. It says nothing of whether the runtime answers.
    pub fn services_keep_running(
        &self,
        name: &SandboxName,
        settle: Duration,
        limit: Duration,
    ) -> Result<bool> {
        let running = || -> Result<Option<Vec<(ServiceLabel, u32)>>> {
            let mut pids = Vec::new();
            for label in self.installed_labels(name)? {
                match self.services.status(&label)? {
                    ServiceStatus::Running { pid } => pids.push((label, pid)),
                    _ => return Ok(None),
                }
            }
            Ok((!pids.is_empty()).then_some(pids))
        };
        let until = Instant::now() + limit;
        loop {
            let first = running()?;
            std::thread::sleep(settle);
            if first.is_some() && running()? == first {
                return Ok(true);
            }
            if Instant::now() >= until {
                return Ok(false);
            }
        }
    }

    /// Whether a runtime update of `name` runs now, or one that began
    /// earlier is not known to have ended: its next update is refused
    /// until then. `true` when that cannot be told.
    pub fn update_may_run(&self, name: &SandboxName) -> bool {
        self.claim_update(name, false).is_err()
    }

    /// Whether a host or sandbox pause in force holds the runtime services
    /// of `name` down (ADR 0079), so that services an update put back do
    /// not include them.
    pub fn held_down_by_pause(&self, name: &SandboxName) -> Result<bool> {
        let Some(host) = self.state.host_pause()? else {
            return Ok(false);
        };
        Ok(match self.state.sandbox_pause(name)? {
            Some(row) => row.released.is_none(),
            None => host.pause_all,
        })
    }

    /// What `enclos runtime update` would say and ask before updating
    /// `name`, read once for a host caller to show ([`UpdatePreview`]).
    /// Refused as [`Engine::update_plan`] is, and refused when the sandbox
    /// changed between the preflight's reading and the plan's (its
    /// instance, runtime, active policy, state, services or open
    /// sessions): a preview's preflight and plan are of one sandbox
    /// instance and one runtime. What it does besides reading is said on
    /// [`UpdatePreview`].
    pub fn preview_runtime_update(&self, name: &SandboxName) -> Result<UpdatePreview> {
        let first = self.record(name)?.instance_id;
        let (preflight, read) = self.update_preflight_seen(name)?;
        let (plan, seen, instance) = self.read_update_shown(name)?;
        if instance != first {
            return Err(Error::Session {
                what: format!(
                    "sandbox {name} was removed and created again while the update's plan was read. No logical sandbox or update state was changed (local bookkeeping may have occurred). Run `enclos runtime update {name}` again to see what it interrupts."
                ),
            });
        }
        if seen != read {
            return Err(Error::Session {
                what: format!(
                    "sandbox {name} changed while the update's plan was read (its runtime, its active policy, its state, its services or its open sessions). No logical sandbox or update state was changed (local bookkeeping may have occurred). Run `enclos runtime update {name}` again to see what it interrupts."
                ),
            });
        }
        Ok(UpdatePreview {
            install: self.layout.data().to_owned(),
            sandbox: name.clone(),
            instance,
            plan,
            preflight,
            seen,
        })
    }

    /// Whether the sandbox `preview` was read from is still as it was read,
    /// read again now: refused when this is another install, when the
    /// sandbox was removed and created again, or when its runtime, active
    /// policy, state, services or open sessions differ, and refused as
    /// [`Engine::update_plan`] is (a running update among the refusals).
    ///
    /// Holds no turn or lock once it returns: an answer of yes says what
    /// was true while it read, not what an update would find after it.
    /// What it does besides reading is said on [`UpdatePreview`].
    pub fn check_runtime_update_preview(&self, preview: &UpdatePreview) -> Result<()> {
        let name = &preview.sandbox;
        // Before anything of `name` is read: a preview read by another
        // install is no reading of this one's sandbox of that name. The
        // install is told by its data folder as spelled, so one spelled
        // otherwise is refused too, never taken for this one.
        if preview.install != self.layout.data() {
            return Err(Error::Session {
                what: format!(
                    "the update's plan for sandbox {name} was shown by another enclos install, not this one, so it does not say what an update here would interrupt. No logical sandbox or update state was changed (local bookkeeping may have occurred). Run `enclos runtime update {name}` to see what it interrupts."
                ),
            });
        }
        let (_, seen, instance) = self.read_update_shown(name)?;
        if instance != preview.instance {
            return Err(Error::Session {
                what: format!(
                    "sandbox {name} was removed and created again after the update's plan was shown, so the plan was for another sandbox. No logical sandbox or update state was changed (local bookkeeping may have occurred). Run `enclos runtime update {name}` to see what it interrupts."
                ),
            });
        }
        if seen != preview.seen {
            return Err(Error::Session {
                what: format!(
                    "sandbox {name} changed after the update's plan was shown (its runtime, its active policy, its state, its services or its open sessions), so the plan no longer says what an update would interrupt. No logical sandbox or update state was changed (local bookkeeping may have occurred). Run `enclos runtime update {name}` again to see what it interrupts now."
                ),
            });
        }
        Ok(())
    }

    /// [`Engine::update_plan`] of `name` and the instance it was read
    /// from: the instance is read before and after, and as instances are
    /// never reused, the two the same means the plan was read from it.
    fn read_update_shown(&self, name: &SandboxName) -> Result<(Plan, UpdateSeen, String)> {
        let instance = self.record(name)?.instance_id;
        let (plan, seen) = self.update_plan(name)?;
        if self.record(name)?.instance_id != instance {
            return Err(Error::Session {
                what: format!(
                    "sandbox {name} was removed and created again while the update's plan was read. No logical sandbox or update state was changed (local bookkeeping may have occurred). Run `enclos runtime update {name}` again to see what it interrupts."
                ),
            });
        }
        Ok((plan, seen, instance))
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
        let record = self.record(name)?;
        self.check_interrupted_install(name, record.runtime)?;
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
        let record = self.record(name)?;
        self.check_interrupted_install(name, record.runtime)?;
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
        self.update_runtime_told(by, name, runtime, confirm, limit, shown)
            .0
    }

    /// [`Engine::update_runtime_shown`], and whether one that failed is
    /// known to have left the sandbox as it was: it ended before its step
    /// 6, and what was paused beside it, if anything, was put back.
    fn update_runtime_told(
        &self,
        by: &Actor,
        name: &SandboxName,
        runtime: &dyn RuntimeAdapter,
        confirm: Confirm,
        limit: Option<Duration>,
        shown: Option<&UpdateSeen>,
    ) -> (Result<Planned<UpdateEnd>>, bool) {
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
                match self.put_back_paused(by, name, claim) {
                    Ok(()) => (Err(error), true),
                    Err(why) => (Err(super::pause::paused_not_back(name, error, &why)), false),
                }
            }
            // Refused before it claimed the update, or let go of it later.
            (ended, None) => (ended, false),
            (ended, claim) => {
                drop(claim);
                (ended, false)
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
        let record = self.record(name)?;
        self.check_interrupted_install(name, record.runtime)?;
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
            return Err(Error::UpdatePreviewChanged {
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
            let (cmd, sha256) = self.stage_install(name, runtime, None)?;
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
        let cancelled = || Error::UpdateCancelled {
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
                    (Ok(()), _) => Error::UpdatePreviewChanged {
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
            return Err(Error::UpdateCancelled { what: said });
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
        let record = self.state.get(name)?.ok_or_else(|| Error::NoSuchSandbox {
            name: name.to_string(),
        })?;
        self.check_interrupted_install(name, Some(kind))?;
        let active = self.policy(name)?;
        // The install resolves `policy.toml`, which holds the pending
        // change: it would be in force without the restart it needs.
        if active.pending.is_some() {
            return Err(Error::PolicyPending {
                sandbox: name.to_string(),
            });
        }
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
        // A first install of a runtime with fresh settings: an earlier
        // attempt's `created` record says enclos made them already, and
        // anything else at their folder is not enclos's to write.
        let fresh = match runtime
            .fresh_settings()
            .filter(|_| record.runtime.is_none())
        {
            None => FreshPlan::None,
            Some(settings) => {
                match self.read_fresh_install(name, &record.instance_id, kind, &settings)? {
                    Some(created) => FreshPlan::Created(settings, created),
                    None if self.fresh_folder_is_absent(name, kind, &settings)? => {
                        FreshPlan::Create(settings)
                    }
                    None => FreshPlan::None,
                }
            }
        };
        let leftover = match runtime.fresh_settings() {
            Some(_) if record.runtime == Some(kind) => {
                self.leftover_fresh_record(name, &record.instance_id, kind)
            }
            _ => None,
        };
        Ok(InstallPlan {
            overrides,
            active: active.version.version,
            added,
            first: record.runtime.is_none(),
            listens: asks && listening && !active.snapshot.policy.net.listen,
            listen_kept_off: asks && !listening,
            also,
            proxy_runs: self.proxy_runs(name)?,
            backend: record.backend,
            instance_id: record.instance_id,
            fresh,
            leftover,
        })
    }

    /// Whether nothing at all is at the fresh settings' folder in the
    /// sandbox home, looked at without following a link: a link there, or
    /// what cannot be read, is an error rather than taken for nothing.
    fn fresh_folder_is_absent(
        &self,
        name: &SandboxName,
        kind: RuntimeKind,
        settings: &FreshSettings,
    ) -> Result<bool> {
        let folder = HomePath::new(settings.folder).ok_or_else(|| Error::Session {
            what: format!(
                "the {kind} adapter names a folder outside the sandbox home: {}",
                settings.folder
            ),
        })?;
        match crate::runtime::home::stat(&self.sandbox_home(name), &folder) {
            Ok(found) => Ok(found.is_none()),
            Err(why) => Err(Error::Session {
                what: format!(
                    "enclos cannot read what is at ~/{} in sandbox {name} ({why}), so it cannot tell whether {kind}'s settings already exist. Look at the sandbox home with `enclos connect {name}` first",
                    settings.folder
                ),
            }),
        }
    }

    /// After a fresh install's installer ran: what the default its settings
    /// set is now, when it was read and is not what enclos created them
    /// with, or why it could not be read, which says nothing of whether it
    /// holds. None when it was read and holds. Read and said, never written
    /// back.
    fn fresh_default_not_in_force(
        &self,
        name: &SandboxName,
        runtime: &dyn RuntimeAdapter,
        settings: FreshSettings,
    ) -> Option<FreshDefaultSeen> {
        match runtime.fresh_defaults(&self.sandbox_home(name)) {
            Ok(FreshDefaults::Applied) => None,
            Ok(FreshDefaults::Kept(what)) => Some(FreshDefaultSeen::NotInForce(what)),
            Ok(FreshDefaults::Absent) => Some(FreshDefaultSeen::NotInForce(format!(
                "{} is not set",
                settings.setting
            ))),
            Err(why) => Some(FreshDefaultSeen::Unreadable(format!(
                "enclos cannot read whether {} is still {} ({why})",
                settings.setting, settings.value
            ))),
        }
    }

    /// Before a first install creates its runtime's fresh settings in the
    /// home: no other session of the sandbox runs, as it could write the
    /// home meanwhile. None starts while the state lock is held. One that
    /// cannot be looked at counts as running. The sandbox's proxy, recorded
    /// as a session too, writes nothing in the home, and is not one of them.
    fn ensure_no_session_beside_fresh_settings(
        &self,
        name: &SandboxName,
        kind: RuntimeKind,
    ) -> Result<()> {
        let open: Vec<_> = self
            .state
            .sessions(name, true)?
            .into_iter()
            .filter(|s| s.kind != SessionKind::Proxy)
            .collect();
        if open.is_empty() {
            return Ok(());
        }
        let running = match self.look_now(name) {
            Ok(look) => open.iter().filter(|s| !look.is_gone(s)).count(),
            Err(e) => {
                return Err(Error::Session {
                    what: format!(
                        "enclos cannot tell whether the sessions recorded in sandbox {name} still run ({e}), and one could write the home while enclos creates {kind}'s initial settings there, so nothing was changed. End them with `enclos sandbox stop {name}`, then run `enclos runtime install {kind} --sandbox {name}` again"
                    ),
                });
            }
        };
        if running == 0 {
            return Ok(());
        }
        Err(Error::Session {
            what: format!(
                "{running} session(s) of sandbox {name} still run, and could write the home while enclos creates {kind}'s initial settings there, so nothing was changed. End them (`enclos sandbox stop {name}` ends them all), then run `enclos runtime install {kind} --sandbox {name}` again"
            ),
        })
    }

    /// Undoes the install after `failure` ([`Engine::undo_install`]) and
    /// returns the error that says so: `failed(Some((policy, runtime)))`,
    /// given the policy version now in force and the runtime recorded, or,
    /// when the install's end could not be recorded, [`Error::CleanupFailed`]
    /// around `failed(None)` that names that error too. Neither error, nor a
    /// record `failed` names, is lost to the other.
    #[allow(clippy::too_many_arguments)]
    fn undo_install_saying(
        &self,
        by: &Actor,
        name: &SandboxName,
        kind: RuntimeKind,
        expected_instance_id: &str,
        why: &str,
        failed: impl FnOnce(Option<(u32, Option<RuntimeKind>)>) -> Error,
    ) -> Error {
        match self.undo_install(by, name, kind, expected_instance_id, why) {
            Ok(ended) => failed(Some(ended)),
            Err(undo_err) => Error::CleanupFailed {
                error: Box::new(failed(None)),
                left: cleanup_left(name, kind, &undo_err),
            },
        }
    }

    /// Verifies that sandbox `name` still exists and belongs to
    /// `expected_instance_id`, failing closed so an in-flight install can never
    /// attach policy, runtime, or provenance changes to a removed or recreated
    /// sandbox instance.
    fn verify_sandbox_instance(
        &self,
        name: &SandboxName,
        kind: RuntimeKind,
        expected_instance_id: &str,
    ) -> Result<SandboxRecord> {
        let record = self.state.get(name)?.ok_or_else(|| Error::Session {
            what: format!(
                "sandbox {name} was removed while installing {kind}; stopping without modifying state"
            ),
        })?;
        if record.instance_id != expected_instance_id {
            return Err(Error::Session {
                what: format!(
                    "sandbox {name} was recreated as a different instance while installing {kind}; stopping without attaching state to the new instance"
                ),
            });
        }
        Ok(record)
    }

    /// After a failed install, the runtime the record has: an install
    /// records its runtime only on success, so that is the one the sandbox
    /// had before, none or the same one, unless another install succeeded
    /// meanwhile. With one, the policy is resolved again with it. With none,
    /// the policy is left as it is: the install allowed nothing, and a
    /// runtime's layer in force that is not the install's is the guarded
    /// launches' and the proxy's to refuse, never taken back here with
    /// changes nobody was asked about. Returns the active version and that
    /// runtime.
    fn undo_install(
        &self,
        by: &Actor,
        name: &SandboxName,
        kind: RuntimeKind,
        expected_instance_id: &str,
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
                None => format!(
                    "{why}; policy v{} in force, with nothing this install allowed for {kind}",
                    v.version
                ),
            },
            |lock| {
                let record = self.verify_sandbox_instance(name, kind, expected_instance_id)?;
                match record.runtime {
                    None => Ok((self.active_policy(name)?.0, None)),
                    // A change saved as pending while the installer ran
                    // stays pending.
                    Some(_) => Ok((self.resolve_again(lock, by, name)?, record.runtime)),
                }
            },
        )?;
        Ok((version.version, recorded))
    }

    /// [`Engine::undo_install`] after `err`: `err`, or, when the install's
    /// end could not be recorded, [`Error::CleanupFailed`] around it saying
    /// so.
    fn undo_install_after(
        &self,
        by: &Actor,
        name: &SandboxName,
        kind: RuntimeKind,
        expected_instance_id: &str,
        err: Error,
    ) -> Error {
        let undo = self.undo_install(by, name, kind, expected_instance_id, &err.to_string());
        match (err, undo) {
            (err, Ok(_)) => err,
            (Error::CleanupFailed { error, left }, Err(undo_err)) => Error::CleanupFailed {
                error,
                left: format!("{left}; and {}", cleanup_left(name, kind, &undo_err)),
            },
            (err, Err(undo_err)) => Error::CleanupFailed {
                error: Box::new(err),
                left: cleanup_left(name, kind, &undo_err),
            },
        }
    }

    /// Path to the per-sandbox advisory lock serializing runtime installs.
    pub(super) fn install_lock_path(&self, name: &SandboxName) -> PathBuf {
        self.layout.sandbox_dir(name.as_str()).join("install.lock")
    }

    fn acquire_install_lock(&self, name: &SandboxName) -> Result<InstallLock> {
        let path = self.install_lock_path(name);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(|e| Error::Session {
                what: format!(
                    "enclos cannot open the runtime install lock {}: {e}",
                    path.display()
                ),
            })?;
        match file.try_lock() {
            Ok(()) => Ok(InstallLock { _file: file }),
            Err(TryLockError::WouldBlock) => Err(Error::Session {
                what: format!(
                    "another runtime install is already in progress for sandbox {name}; wait for it to finish before installing again"
                ),
            }),
            Err(TryLockError::Error(e)) => Err(Error::Session {
                what: format!(
                    "enclos cannot acquire the runtime install lock {}: {e}",
                    path.display()
                ),
            }),
        }
    }

    /// Refuses sandbox removal while another process holds the per-sandbox
    /// runtime install lock.
    pub(super) fn ensure_no_install_in_progress(&self, name: &SandboxName) -> Result<()> {
        match self.install_in_progress(name)? {
            false => Ok(()),
            true => Err(Error::Session {
                what: format!(
                    "sandbox {name} has a runtime install in progress; wait for it to finish before removing the sandbox"
                ),
            }),
        }
    }

    /// Whether a runtime install, in this process or another, holds the
    /// per-sandbox install lock. A lock held by none is taken and let go at
    /// once.
    fn install_in_progress(&self, name: &SandboxName) -> Result<bool> {
        let path = self.install_lock_path(name);
        let cannot = |e: std::io::Error| Error::Session {
            what: format!(
                "enclos cannot check the runtime install lock {}: {e}",
                path.display()
            ),
        };
        let file = match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(cannot(e)),
        };
        match file.try_lock() {
            Ok(()) => Ok(false),
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(TryLockError::Error(e)) => Err(cannot(e)),
        }
    }

    /// Before a session starts in sandbox `name`, under the state `lock`: a
    /// runtime's layer in the active policy with no such runtime recorded,
    /// as an install of an earlier enclos left it when it stopped before it
    /// could take its destinations back, is revoked first, so that no
    /// session runs under it. No install of this enclos allows anything
    /// before its runtime is recorded, so while an install holds the
    /// install lock, such a layer is not that install's either: nothing
    /// starts, its installer included, until the install ended and a launch
    /// revoked it. When it cannot be revoked, nothing starts. This guards
    /// the sessions enclos starts; the proxy refuses new connections under
    /// such a layer on its own (design §14).
    pub(super) fn revoke_abandoned_install_policy(
        &self,
        lock: &StateLock,
        by: &Actor,
        name: &SandboxName,
    ) -> Result<()> {
        let Some(record) = self.state.get(name)? else {
            return Ok(());
        };
        let temporary = self
            .state
            .active_policy(name)?
            .filter(|(_, snap)| snap.layer_without_its_runtime(record.runtime).is_some())
            .map(|(_, snap)| snap.id);
        let Some(held) = temporary else {
            return Ok(());
        };
        if self.install_in_progress(name)? {
            return Err(Error::Session {
                what: format!(
                    "a runtime install is in progress in sandbox {name}, and its active policy holds a runtime's destinations with no such runtime recorded, which no install of this enclos allows, so nothing starts under them, that install's own installer included; run this again once it has ended"
                ),
            });
        }
        let revoked = self
            .unrelated_policy_change(name)
            .and_then(|refused| match refused {
                Some(what) => Ok(Some(what)),
                None => self
                    .revoke_install_destinations(lock, by, name)
                    .map(|()| None),
            })
            .map_err(|error| Error::WithContext {
                what: format!(
                    "the active policy of sandbox {name} still allows the destinations of a runtime install that did not finish, and enclos could not revoke them ({error}), so nothing starts under them. Run `enclos runtime install` for that runtime in sandbox {name} again, which revokes them first"
                ),
                error: Box::new(error),
            })?;
        if let Some(what) = revoked {
            return Err(Error::Session { what });
        }
        // Said only when the policy in force changed: one the runtime's
        // layer added nothing to stays as it was.
        if self
            .state
            .active_policy(name)?
            .is_some_and(|(_, snap)| snap.id != held)
        {
            crate::notes::say(&format!(
                "revoked the destinations a runtime install that did not finish left in the policy of sandbox {name}, before starting"
            ));
        }
        Ok(())
    }

    /// With no runtime recorded and a runtime install's destinations in the
    /// active policy: what is wrong with taking them back now, or None when
    /// nothing is. Taking them back resolves the active `policy.toml`, and
    /// a pending one, again without the runtime's destinations
    /// ([`Engine::resolve_with_runtime`]). That gives the policy the install
    /// was authorized with, less its destinations, only when the inputs it
    /// was resolved from are this enclos's: the same enclos version,
    /// built-in defaults and template. Resolved from other inputs, as after
    /// an upgrade of enclos while the install was interrupted, it would also
    /// apply what those changed, which `policy refresh` lists and asks
    /// about first (design §7): refused here rather than applied unasked,
    /// unless resolving again changes no rule, in force or pending, at all,
    /// in which case there is nothing to ask about, and `policy refresh`
    /// would find nothing to change.
    fn unrelated_policy_change(&self, name: &SandboxName) -> Result<Option<String>> {
        let (version, active) = self.active_policy(name)?;
        if active.inputs.adapter.is_none() {
            return Ok(None);
        }
        let now = self.checked_policy(name, active.overrides_text())?;
        let mut changed = changed_inputs(&active.inputs, &now.inputs);
        // Whether resolving again changes any rule in force or pending: when
        // none, it applies nothing unasked, whatever inputs changed.
        let mut same_rules = now.policy == active.policy;
        if let Some((_, pending)) = self.state.pending_policy(name)? {
            let again = self.checked_policy(name, pending.overrides_text())?;
            same_rules &= again.policy == pending.policy;
            for input in changed_inputs(&pending.inputs, &again.inputs) {
                if !changed.contains(&input) {
                    changed.push(input);
                }
            }
        }
        if changed.is_empty() || same_rules {
            return Ok(None);
        }
        let would = differences(&active.policy, &now.policy, &[]);
        Ok(Some(format!(
            "the active policy v{} of sandbox {name} still allows the destinations of a runtime install that did not finish, and was resolved by another enclos ({} changed since): taking them back now would resolve it again from this enclos's, which would {}. That is not what the install was authorized with, so nothing was changed and nothing starts. Run `enclos policy refresh {name}`, which lists each change and asks before it applies them",
            version.version,
            changed.join(", "),
            match would.is_empty() {
                true => "change nothing else".to_owned(),
                false => would.join("; "),
            }
        )))
    }

    /// With no runtime recorded, takes back what a runtime install added to
    /// the active policy: resolves it, and a pending one, again from each
    /// one's own `policy.toml` text, without the runtime's layer, so an
    /// edit of the file not applied stays unapplied. Both are worked out
    /// first, then saved in one transaction: the active policy always, as
    /// one still naming the runtime would be taken for an install's on
    /// every launch, even when its rules are the same; a pending one only
    /// when resolving it changed it. A save that fails leaves both as they
    /// were. A destination the policy allows on its own stays allowed: only
    /// the install's contribution is taken back. The caller has checked
    /// [`Engine::unrelated_policy_change`].
    fn revoke_install_destinations(
        &self,
        lock: &StateLock,
        by: &Actor,
        name: &SandboxName,
    ) -> Result<()> {
        let (_, active) = self.active_policy(name)?;
        let now = self.checked_policy(name, active.overrides_text())?;
        let named = |_: ()| Error::Session {
            what: format!(
                "the policy of sandbox {name} still names a runtime install's destinations once resolved again without them, so enclos cannot show they were taken back; nothing was changed"
            ),
        };
        if now.inputs.adapter.is_some() {
            return Err(named(()));
        }
        let active_changes = active.inputs.adapter.is_some() || now.id != active.id;
        match self.state.pending_policy(name)? {
            Some((p, pending)) => {
                let again = self.checked_policy(name, pending.overrides_text())?;
                if again.inputs.adapter.is_some() {
                    return Err(named(()));
                }
                if active_changes || again.id != pending.id {
                    let active = active_changes.then_some(&now);
                    self.state
                        .save_pending(lock, name, &again, active, by, p.restores)?;
                }
            }
            None if active_changes => {
                self.state.save_policy(lock, name, &now, by, None)?;
            }
            None => {}
        }
        Ok(())
    }

    /// When a sandbox is removed with `--keep-data`: removes its
    /// fresh-install record, under the install lock, when it is one this
    /// enclos writes, whatever instance or runtime it names, as every such
    /// record in the folder belongs to an instance that is gone. A record
    /// enclos does not write, a link, and any other `fresh-install-init.*`
    /// entry are kept and said: a sandbox created again under the name
    /// refuses them, as its instance differs, until a person removes them.
    pub(super) fn clear_fresh_install_on_remove(&self, name: &SandboxName) {
        let path = self.fresh_install_record(name);
        let say = |what: String| crate::notes::say(&what);
        // An install that took the lock since the removal checked it reads
        // the record: leave it to that install, which then fails on the
        // removed instance.
        let Ok(_lock) = self.acquire_install_lock(name) else {
            say(format!(
                "kept the fresh-install record {}, if any, as a runtime install holds the install lock of sandbox {name}",
                path.display()
            ));
            return;
        };
        let dir = match self.open_sandbox_folder(name) {
            Ok(dir) => dir,
            Err(e) => {
                say(format!(
                    "cannot open the folder of sandbox {name} to remove its fresh-install record: {e}"
                ));
                return;
            }
        };
        let bytes = match read_entry(&dir, RECORD, MAX_RECORD) {
            Ok(Some((bytes, _))) => Some(bytes),
            Ok(None) => None,
            Err(e) => {
                say(format!(
                    "kept the fresh-install record {}, as enclos cannot read it ({e})",
                    path.display()
                ));
                None
            }
        };
        if let Some(bytes) = bytes {
            match FreshInstallRecord::parse(&bytes) {
                None => say(format!(
                    "kept the fresh-install record {}, which is not one this enclos writes",
                    path.display()
                )),
                Some(_) => match new_id() {
                    Err(e) => say(format!(
                        "kept the fresh-install record {}, as enclos cannot name its removal ({e})",
                        path.display()
                    )),
                    Ok(id) => {
                        match remove_record(&dir, &id, &bytes, &mut FreshInstallOps::real()) {
                            Ok(Removal::Absent | Removal::Removed) => {}
                            Ok(Removal::RemovedUnsynced(e)) => say(format!(
                                "removed the fresh-install record {}, but could not sync its folder ({e}): a crash could bring it back, which a sandbox created again under the name refuses",
                                path.display()
                            )),
                            Ok(Removal::Kept(why)) => say(format!(
                                "kept the fresh-install record {}: {why}",
                                path.display()
                            )),
                            Err(e) => say(format!(
                                "cannot remove the fresh-install record {}: {e}",
                                path.display()
                            )),
                        }
                    }
                },
            }
        }
        match leftover_entries(&dir) {
            Ok(left) if left.is_empty() => {}
            Ok(left) => say(format!(
                "kept {} in the folder of sandbox {name}, left by an install that did not finish: a sandbox created again under the name refuses them until a person removes them",
                left.join(", ")
            )),
            Err(e) => say(format!(
                "cannot list the folder of sandbox {name} for what an install left: {e}"
            )),
        }
    }

    /// Takes back a runtime's layer an interrupted install of an earlier
    /// enclos left in the active policy while no runtime is recorded, once
    /// the exclusive `install.lock` is held, never with changes nobody was
    /// asked about. No install of this enclos leaves one. A fresh-install
    /// record is left as it is: planning reads it.
    fn recover_interrupted_install(&self, by: &Actor, name: &SandboxName) -> Result<()> {
        let Some(record) = self.state.get(name)? else {
            return Ok(());
        };
        if record.runtime.is_some() {
            return Ok(());
        }
        let temporary = |engine: &Engine| -> Result<bool> {
            Ok(engine
                .state
                .active_policy(name)?
                .is_some_and(|(_, snap)| snap.inputs.adapter.is_some()))
        };
        if !temporary(self)? {
            return Ok(());
        }
        self.write(
            by,
            "runtime install recovery",
            Some(name.to_string()),
            |recovered: &String| recovered.clone(),
            |lock| {
                let Some(record) = self.state.get(name)? else {
                    return Ok("sandbox removed".to_owned());
                };
                if record.runtime.is_some() {
                    return Ok("runtime already recorded".to_owned());
                }
                if !temporary(self)? {
                    return Ok("nothing to recover".to_owned());
                }
                if let Some(what) = self.unrelated_policy_change(name)? {
                    return Err(Error::Session { what });
                }
                self.revoke_install_destinations(lock, by, name)?;
                Ok(
                    "revoked the runtime destinations an earlier interrupted install left"
                        .to_owned(),
                )
            },
        )?;
        Ok(())
    }

    /// The sandbox's home folder, which is `~` for everything that runs in it.
    pub fn sandbox_home(&self, name: &SandboxName) -> PathBuf {
        self.layout.sandbox_home(name.as_str())
    }

    /// The fresh-install record: a file beside the sandbox home, in the
    /// sandbox's folder, which the host writes and the sandbox cannot
    /// ([`FreshInstallRecord`]). It outlives a failed or interrupted attempt,
    /// so that a retry knows enclos created the runtime's settings, or
    /// refuses to guess when enclos may have begun to and never recorded
    /// that it finished.
    pub(super) fn fresh_install_record(&self, name: &SandboxName) -> PathBuf {
        self.layout
            .sandbox_dir(name.as_str())
            .join("fresh-install-init")
    }

    /// What a person does about a fresh-install record enclos will not rely
    /// on, at planning.
    fn remove_record_advice(name: &SandboxName, kind: RuntimeKind) -> String {
        format!(
            "It is kept as it is, and nothing was changed. {}",
            interrupted_install_guidance(name, kind)
        )
    }

    /// Durable marker written beside the sandbox home right before the
    /// installer spawns, so a process kill (SIGKILL) or crash while the
    /// installer runs is detected on the next use.
    fn write_install_in_progress(
        &self,
        name: &SandboxName,
        kind: RuntimeKind,
        instance_id: &str,
        attempt_id: &str,
    ) -> Result<FileId> {
        let dir = self.open_sandbox_folder(name).map_err(|e| Error::Session {
            what: format!(
                "enclos cannot open the folder of sandbox {name} to mark the runtime install ({e}), so the installer did not run; nothing was changed"
            ),
        })?;
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match rustix::fs::openat(
            &dir,
            INSTALL_IN_PROGRESS,
            flags,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => fd,
            Err(Errno::EXIST) => {
                return Err(Error::Session {
                    what: interrupted_install_message(name, kind),
                });
            }
            Err(e) => {
                return Err(Error::Session {
                    what: format!(
                        "enclos cannot write the runtime install marker for sandbox {name} ({e}), so the installer did not run; nothing was changed"
                    ),
                });
            }
        };
        let mut file = File::from(fd);
        let id = id_of(&file).map_err(|e| Error::Session {
            what: format!(
                "enclos cannot stat the runtime install marker for sandbox {name} ({e}), so the installer did not run"
            ),
        })?;
        let body = format!("runtime={kind}\ninstance_id={instance_id}\nattempt_id={attempt_id}\n");
        let wrote = file
            .write_all(body.as_bytes())
            .and_then(|()| file.sync_all())
            .and_then(|()| dir.sync_all());
        if let Err(e) = wrote {
            self.clear_install_in_progress(name, id);
            return Err(Error::Session {
                what: format!(
                    "enclos cannot sync the runtime install marker for sandbox {name} ({e}), so the installer did not run; nothing was changed"
                ),
            });
        }
        Ok(id)
    }

    fn clear_install_in_progress(&self, name: &SandboxName, id: FileId) {
        let Ok(dir) = self.open_sandbox_folder(name) else {
            return;
        };
        if let Ok(Some((now, _))) = entry_of(&dir, INSTALL_IN_PROGRESS)
            && now == id
        {
            let _ = rustix::fs::unlinkat(&dir, INSTALL_IN_PROGRESS, AtFlags::empty());
            let _ = dir.sync_all();
        }
    }

    pub(super) fn check_interrupted_install(
        &self,
        name: &SandboxName,
        fallback_kind: Option<RuntimeKind>,
    ) -> Result<()> {
        let fallback_label = fallback_kind
            .map(|k| k.to_string())
            .unwrap_or_else(|| "<runtime>".to_owned());
        let dir = self.open_sandbox_folder(name).map_err(|e| Error::Session {
            what: format!(
                "enclos cannot check whether an earlier runtime install in sandbox {name} was interrupted ({e}), so it cannot tell what state sandbox {name} is in. Nothing was changed. {}",
                interrupted_install_guidance_for(name, &fallback_label)
            ),
        })?;
        match entry_of(&dir, INSTALL_IN_PROGRESS) {
            Ok(None) => Ok(()),
            Ok(Some(_)) => {
                let runtime_label = read_entry(&dir, INSTALL_IN_PROGRESS, MAX_RECORD)
                    .ok()
                    .flatten()
                    .and_then(|(bytes, _)| parse_install_marker_runtime(&bytes))
                    .map(|k| k.to_string())
                    .unwrap_or(fallback_label);
                Err(Error::Session {
                    what: interrupted_install_message_for(name, &runtime_label),
                })
            }
            Err(e) => Err(Error::Session {
                what: format!(
                    "enclos cannot check whether an earlier runtime install in sandbox {name} was interrupted ({e}), so it cannot tell what state sandbox {name} is in. Nothing was changed. {}",
                    interrupted_install_guidance_for(name, &fallback_label)
                ),
            }),
        }
    }

    /// Opens the sandbox's folder, which holds the fresh-install record and
    /// the home. Its path is enclos's own layout, which only enclos and the
    /// host's user write, and is resolved as every path of that layout is.
    /// Inside it, nothing is opened through a link: the home and every
    /// record are opened with `O_NOFOLLOW` through this descriptor.
    fn open_sandbox_folder(&self, name: &SandboxName) -> std::io::Result<File> {
        let path = self.layout.sandbox_dir(name.as_str());
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        Ok(File::from(rustix::fs::open(&path, flags, Mode::empty())?))
    }

    /// On a reinstall of `kind`: the `created` record of this instance and
    /// `kind` an earlier install that recorded it could not remove, which
    /// this one then removes; None for anything else, which is left as it
    /// is and never read as one.
    fn leftover_fresh_record(
        &self,
        name: &SandboxName,
        instance_id: &str,
        kind: RuntimeKind,
    ) -> Option<FreshInstallRecord> {
        let dir = self.open_sandbox_folder(name).ok()?;
        let (bytes, _) = read_entry(&dir, RECORD, MAX_RECORD).ok()??;
        FreshInstallRecord::parse(&bytes).filter(|record| {
            record.instance_id == instance_id
                && record.runtime == kind
                && record.phase == FreshInstallPhase::Created
        })
    }

    /// Reads the fresh-install record for sandbox instance `instance_id`,
    /// at planning, through the sandbox's folder and without following a
    /// link. Only a `created` record that this enclos wrote for this
    /// instance and `kind` is returned, once its folder is synced again, so
    /// that a `created` record whose sync failed is relied on only once it
    /// is shown durable: enclos created the settings. None when there is no
    /// record. Any other record (unreadable, a link, of another format,
    /// another instance's or another runtime's, or an `intent` that never
    /// became `created`), and any `fresh-install-init.*` entry an attempt
    /// that did not finish left beside it, is refused, kept as it is, with
    /// what a person does about it.
    fn read_fresh_install(
        &self,
        name: &SandboxName,
        instance_id: &str,
        kind: RuntimeKind,
        settings: &FreshSettings,
    ) -> Result<Option<FreshInstallRecord>> {
        let path = self.fresh_install_record(name);
        let advice = || Self::remove_record_advice(name, kind);
        let cannot = |e: std::io::Error| Error::Session {
            what: format!(
                "enclos cannot read the fresh-install record {} ({e}), so it cannot tell whether it created {kind}'s settings in the sandbox home of {name}. {}",
                path.display(),
                advice()
            ),
        };
        let dir = self.open_sandbox_folder(name).map_err(cannot)?;
        let left = leftover_entries(&dir).map_err(cannot)?;
        if !left.is_empty() {
            return Err(Error::Session {
                what: format!(
                    "an earlier install of a runtime in sandbox {name} left {} beside the fresh-install record {}, while replacing or removing it, so enclos cannot tell what the record says about {kind}'s settings. They are kept as they are, and nothing was changed. {}",
                    left.join(", "),
                    path.display(),
                    interrupted_install_guidance(name, kind)
                ),
            });
        }
        let bytes = match read_entry(&dir, RECORD, MAX_RECORD).map_err(cannot)? {
            Some((bytes, _)) => bytes,
            None => return Ok(None),
        };
        let Some(record) = FreshInstallRecord::parse(&bytes) else {
            return Err(Error::Session {
                what: format!(
                    "the fresh-install record {} is not one this enclos writes, so enclos cannot tell what it says about {kind}'s settings in the sandbox home of {name}. {}",
                    path.display(),
                    advice()
                ),
            });
        };
        if record.instance_id != instance_id {
            return Err(Error::Session {
                what: format!(
                    "the fresh-install record {} belongs to another sandbox instance ({}), not this sandbox ({instance_id}), so enclos relies on nothing it says. {}",
                    path.display(),
                    record.instance_id,
                    advice()
                ),
            });
        }
        if record.runtime != kind {
            return Err(Error::Session {
                what: format!(
                    "the fresh-install record {} is {}'s, not {kind}'s. {}",
                    path.display(),
                    record.runtime,
                    advice()
                ),
            });
        }
        match record.phase {
            FreshInstallPhase::Created => {
                plan_sync(&dir).map_err(|e| Error::Session {
                    what: format!(
                        "the fresh-install record {} says an earlier install created {kind}'s initial settings in sandbox {name}, but enclos cannot sync its folder ({e}), so it cannot show that record durable and does not rely on it. It is kept as it is, and nothing was changed. Run the install again once the folder can be synced",
                        path.display()
                    ),
                })?;
                Ok(Some(record))
            }
            FreshInstallPhase::Intent => Err(Error::Session {
                what: format!(
                    "the fresh-install record {} says an earlier install of {kind} in sandbox {name} was about to create its initial settings, and enclos never recorded that it did, so it cannot tell what is at ~/{} now, nor whose it is. {}",
                    path.display(),
                    settings.folder,
                    advice()
                ),
            }),
        }
    }

    /// Creates a first install's `settings` in the sandbox home, before its
    /// installer runs, under the state lock and while no session of the
    /// sandbox runs, as one audited step. First the `intent` record, synced;
    /// then the folder and file, made in a staging folder of the attempt's
    /// own, synced, moved into the home without replacing anything and
    /// checked ([`create_settings`]); then the `created` record in place of
    /// the `intent` one, synced ([`replace_record`]). Anything at the
    /// folder (another writer's, a link, a crash's leftover) before the
    /// move means nothing is created and the `intent` record is taken back.
    /// From the move on, a failure leaves the `intent` record, which every
    /// later install refuses until a person inspects the home: enclos
    /// cannot say what it created. A `created` record that cannot be synced
    /// stops the install before its installer. A process on the host that
    /// writes the home meanwhile is not held off by the lock; creating
    /// without replacing is what keeps its bytes.
    #[allow(clippy::too_many_arguments)]
    fn create_fresh_settings(
        &self,
        by: &Actor,
        name: &SandboxName,
        kind: RuntimeKind,
        expected_instance_id: &str,
        attempt_id: &str,
        settings: FreshSettings,
        ops: &mut FreshInstallOps,
    ) -> Result<()> {
        let shown = format!("~/{}/{}", settings.folder, settings.file);
        let path = self.fresh_install_record(name);
        let intent = FreshInstallRecord {
            runtime: kind,
            instance_id: expected_instance_id.to_owned(),
            attempt_id: attempt_id.to_owned(),
            phase: FreshInstallPhase::Intent,
        };
        let created = FreshInstallRecord {
            phase: FreshInstallPhase::Created,
            ..intent.clone()
        };
        // Whether the `created` record was written, which an error closing
        // the audit entry afterwards does not undo.
        let mut recorded = false;
        let made = self.write(
            by,
            "runtime fresh settings",
            Some(format!("{name} {kind}")),
            |_: &()| {
                format!(
                    "created {shown}, setting {} to {}",
                    settings.setting, settings.value
                )
            },
            |_lock| {
                let record = self.verify_sandbox_instance(name, kind, expected_instance_id)?;
                if record.runtime.is_some() {
                    return Err(Error::Session {
                        what: format!(
                            "a runtime was recorded in sandbox {name} while installing {kind}; enclos created nothing in its home"
                        ),
                    });
                }
                // Nothing of the sandbox runs, and none starts while the
                // state lock is held: nothing in it writes the home meanwhile.
                self.ensure_no_session_beside_fresh_settings(name, kind)?;
                let dir = self.open_sandbox_folder(name).map_err(|e| Error::Session {
                    what: format!(
                        "enclos cannot open the folder of sandbox {name} ({e}), so it created nothing in its home; nothing was changed"
                    ),
                })?;
                self.write_intent_record(name, &dir, &intent, ops)?;
                let left = |why: &str| Error::Session {
                    what: format!(
                        "enclos began creating {kind}'s initial settings {shown} in the sandbox home of {name}, but {why}, so it cannot show what it created there. The installer did not run, and nothing else was changed. {}. {}",
                        self.record_state(name),
                        interrupted_install_guidance(name, kind)
                    ),
                };
                match create_settings(&dir, &self.sandbox_home(name), &settings, attempt_id, ops) {
                    Ok(()) => {}
                    Err(NotCreated::Nothing(why)) => {
                        let what = format!(
                            "{why}, so enclos created nothing at ~/{} in the sandbox home of {name}, and the installer did not run",
                            settings.folder
                        );
                        let again = format!(
                            "Run `enclos runtime install {kind} --sandbox {name}` again: an install that finds ~/{} treats it as {kind}'s own and creates nothing there",
                            settings.folder
                        );
                        return Err(
                            match remove_record(&dir, attempt_id, intent.format().as_bytes(), ops)
                            {
                                Ok(Removal::Removed) => Error::Session {
                                    what: format!(
                                        "{what}; enclos removed the record saying it was about to, and nothing else was changed. {again}"
                                    ),
                                },
                                Ok(Removal::RemovedUnsynced(e)) => Error::CleanupFailed {
                                    error: Box::new(Error::Session { what }),
                                    left: format!(
                                        "enclos removed the fresh-install record {} saying it was about to create {kind}'s settings, but could not sync its folder ({e}): a crash could bring it back, and every install would refuse it until it is removed",
                                        path.display()
                                    ),
                                },
                                Ok(Removal::Absent) => Error::CleanupFailed {
                                    error: Box::new(Error::Session { what }),
                                    left: format!(
                                        "the fresh-install record {} enclos wrote was no longer there when it went to remove it. {}",
                                        path.display(),
                                        self.record_state(name)
                                    ),
                                },
                                Ok(Removal::Kept(why)) => Error::CleanupFailed {
                                    error: Box::new(Error::Session { what }),
                                    left: format!(
                                        "the fresh-install record {} is not the one enclos wrote ({why}). {}: every install refuses it until a person removes it",
                                        path.display(),
                                        self.record_state(name)
                                    ),
                                },
                                Err(e) => Error::CleanupFailed {
                                    error: Box::new(Error::Session { what }),
                                    left: format!(
                                        "the fresh-install record {}, saying enclos was about to create {kind}'s settings, could not be removed ({e}). {}: every install refuses it until it is removed",
                                        path.display(),
                                        self.record_state(name)
                                    ),
                                },
                            },
                        );
                    }
                    Err(NotCreated::Unknown(why)) => return Err(left(&why)),
                }
                match replace_record(
                    &dir,
                    attempt_id,
                    intent.format().as_bytes(),
                    created.format().as_bytes(),
                    ops,
                ) {
                    Ok(()) => {}
                    Err(Transition::NotDone(e)) => {
                        return Err(left(&format!("it could not record that it created them ({e})")));
                    }
                    // In place, not shown durable: a crash could put the
                    // `intent` record back. Nothing runs on it: the next
                    // install syncs it again before it relies on it.
                    Err(Transition::Unsynced(e)) => {
                        return Err(Error::Session {
                            what: format!(
                                "enclos created {kind}'s initial settings {shown} in the sandbox home of {name}, and recorded that in the fresh-install record {}, but could not sync its folder ({e}), so it cannot show that record durable: a crash could put back the record saying it was about to create them, which every install would then refuse. The installer did not run, and nothing else was changed. {}. The next `enclos runtime install {kind} --sandbox {name}` syncs it again before it relies on it, and refuses while it cannot",
                                path.display(),
                                self.record_state(name)
                            ),
                        });
                    }
                }
                recorded = true;
                Ok(())
            },
        );
        match made {
            Ok(()) => Ok(()),
            Err(e) if recorded => Err(self.created_record_kept(name, kind, e)),
            Err(e) => Err(e),
        }
    }

    /// Writes `record`, an `intent` one, where no record is, in the
    /// sandbox's folder `dir`: a synced file of the attempt's own, moved to
    /// the record's name without replacing anything, then the folder
    /// synced. A record already there is an error, and stays as it is. One
    /// that cannot be shown durable is taken back, only while it is still
    /// the one written, and the error says what is left.
    fn write_intent_record(
        &self,
        name: &SandboxName,
        dir: &File,
        record: &FreshInstallRecord,
        ops: &mut FreshInstallOps,
    ) -> Result<()> {
        let path = self.fresh_install_record(name);
        let bytes = record.format();
        let temp = format!("{RECORD}.{}.new", record.attempt_id);
        let cannot = |e: &dyn std::fmt::Display| {
            format!(
                "enclos cannot write the fresh-install record {} ({e}), so it created nothing in the sandbox home of {name}",
                path.display()
            )
        };
        match publish_file(dir, &temp, bytes.as_bytes(), FreshStep::RecordIntent, ops) {
            Ok(Published::Done) => {}
            Ok(Published::Taken) => {
                return Err(Error::Session {
                    what: format!(
                        "{}; a record appeared there since this install planned, and is kept as it is. Nothing was changed",
                        cannot(&"another one is there")
                    ),
                });
            }
            Err(e) => {
                return Err(Error::Session {
                    what: format!("{}. {}", cannot(&e), self.record_state(name)),
                });
            }
        }
        let Err(e) = ops.sync_dir(dir) else {
            return Ok(());
        };
        // Not shown durable: taken back, as nothing was created yet.
        let what = cannot(&format!("its folder could not be synced: {e}"));
        Err(
            match remove_record(dir, &record.attempt_id, bytes.as_bytes(), ops) {
                Ok(Removal::Removed) => Error::Session {
                    what: format!(
                        "{what}; enclos removed the record it wrote, and nothing else was changed"
                    ),
                },
                Ok(Removal::RemovedUnsynced(e)) => Error::CleanupFailed {
                    error: Box::new(Error::Session { what }),
                    left: format!(
                        "enclos removed the record it wrote, but could not sync that either ({e}): a crash could bring it back, and every install would then refuse it until a person removes it"
                    ),
                },
                Ok(Removal::Absent) => Error::CleanupFailed {
                    error: Box::new(Error::Session { what }),
                    left: format!(
                        "the record enclos wrote was gone when it went to remove it. {}",
                        self.record_state(name)
                    ),
                },
                Ok(Removal::Kept(why)) => Error::CleanupFailed {
                    error: Box::new(Error::Session { what }),
                    left: format!(
                        "the record there is not the one enclos wrote ({why}). {}: every install refuses it until a person removes it",
                        self.record_state(name)
                    ),
                },
                Err(e) => Error::CleanupFailed {
                    error: Box::new(Error::Session { what }),
                    left: format!(
                        "the record enclos wrote could not be removed ({e}). {}: every install refuses it until a person removes it",
                        self.record_state(name)
                    ),
                },
            },
        )
    }

    /// What is at the fresh-install record's name and beside it now, as a
    /// person reads it in an error: the record's phase, or why it cannot be
    /// read, and any `fresh-install-init.*` entry an attempt left. Read
    /// without following a link; changes nothing.
    fn record_state(&self, name: &SandboxName) -> String {
        let path = self.fresh_install_record(name);
        let dir = match self.open_sandbox_folder(name) {
            Ok(dir) => dir,
            Err(e) => {
                return format!(
                    "enclos cannot tell what is at the fresh-install record {} ({e})",
                    path.display()
                );
            }
        };
        let record = match read_entry(&dir, RECORD, MAX_RECORD) {
            Ok(None) => format!("No fresh-install record is at {}", path.display()),
            Ok(Some((bytes, _))) => match FreshInstallRecord::parse(&bytes) {
                Some(record) => format!(
                    "The fresh-install record {} says `{}` for attempt {}, and is kept",
                    path.display(),
                    record.phase.as_str(),
                    record.attempt_id
                ),
                None => format!(
                    "The fresh-install record {} is not one this enclos writes, and is kept",
                    path.display()
                ),
            },
            Err(e) => format!(
                "The fresh-install record {} cannot be read ({e}), and is kept",
                path.display()
            ),
        };
        match leftover_entries(&dir) {
            Ok(left) if left.is_empty() => record,
            Ok(left) => format!(
                "{record}; beside it, {} are kept, which every install refuses until a person removes them",
                left.join(", ")
            ),
            Err(e) => format!("{record}; enclos cannot list what is beside it ({e})"),
        }
    }

    /// Checks that this attempt's installer receipt is in the home as a
    /// plain file holding the attempt's nonce, read through the sandbox's
    /// folder without following a link, and says why when it is not: then
    /// nothing shows that the installer ran. A receipt holding the nonce is
    /// removed, only while it is still the file read, best effort: one left
    /// behind shows nothing to a later attempt, which gives its own nonce
    /// and file name. Anything else at the receipt's name is not enclos's,
    /// and is kept as it is. What the receipt shows, and what it does not,
    /// is said at [`InstallerReceipt`] (design §14).
    fn take_installer_receipt(
        &self,
        name: &SandboxName,
        receipt: &InstallerReceipt,
        ops: &mut FreshInstallOps,
    ) -> std::result::Result<(), String> {
        let shown = format!("~/{}", receipt.file_name);
        let home = self
            .open_sandbox_folder(name)
            .and_then(|dir| open_home_in(&dir))
            .map_err(|e| {
                format!("enclos cannot open the sandbox home to read its receipt ({e})")
            })?;
        let expected = format!("{}\n", receipt.nonce);
        match read_entry(&home, &receipt.file_name, MAX_RECEIPT) {
            Ok(None) => Err(format!("its installer receipt {shown} is not there")),
            Err(e) => Err(format!(
                "its installer receipt {shown} cannot be read as a plain file ({e}), and is kept as it is"
            )),
            Ok(Some((bytes, _))) if bytes != expected.as_bytes() => Err(format!(
                "its installer receipt {shown} does not hold what enclos gave the installer session, and is kept as it is"
            )),
            Ok(Some((_, id))) => {
                match remove_if_same(&home, &receipt.file_name, id, ops) {
                    Ok(true) => {}
                    Ok(false) => crate::notes::say(&format!(
                        "kept the installer receipt {shown} in sandbox {name}: it changed after enclos read it"
                    )),
                    Err(e) => crate::notes::say(&format!(
                        "cannot remove the installer receipt {shown} in sandbox {name}: {e}"
                    )),
                }
                Ok(())
            }
        }
    }

    /// After an install that failed once its installer session may have
    /// started: removes this attempt's installer receipt from the home when
    /// it is there and holds the attempt's nonce, only while it is still the
    /// file read. Anything else at its name is kept as it is, and said.
    fn discard_installer_receipt(
        &self,
        name: &SandboxName,
        receipt: &InstallerReceipt,
        ops: &mut FreshInstallOps,
    ) {
        let shown = format!("~/{}", receipt.file_name);
        let Ok(home) = self
            .open_sandbox_folder(name)
            .and_then(|dir| open_home_in(&dir))
        else {
            return;
        };
        let expected = format!("{}\n", receipt.nonce);
        let kept = match read_entry(&home, &receipt.file_name, MAX_RECEIPT) {
            Ok(None) => None,
            Ok(Some((bytes, id))) if bytes == expected.as_bytes() => {
                match remove_if_same(&home, &receipt.file_name, id, ops) {
                    Ok(true) => None,
                    Ok(false) => Some("it changed after enclos read it".to_owned()),
                    Err(e) => Some(format!("it could not be removed: {e}")),
                }
            }
            Ok(Some(_)) => Some("it does not hold what enclos gave the session".to_owned()),
            Err(e) => Some(format!("it cannot be read as a plain file: {e}")),
        };
        if let Some(why) = kept {
            crate::notes::say(&format!(
                "kept the installer receipt {shown} in sandbox {name}: {why}"
            ));
        }
    }

    /// `error`, saying that the settings enclos created before the
    /// installer ran stay, with the `created` record that says so, and what
    /// that means for the next install.
    fn created_record_kept(&self, name: &SandboxName, kind: RuntimeKind, error: Error) -> Error {
        let path = self.fresh_install_record(name);
        Error::WithContext {
            what: format!("{error}. {}", created_record_left_note(name, kind, &path)),
            error: Box::new(error),
        }
    }

    /// `error`, with [`Engine::created_record_kept`] once a fresh install
    /// created its settings, or relies on an earlier attempt that did.
    fn with_created_note(
        &self,
        name: &SandboxName,
        kind: RuntimeKind,
        fresh: &FreshPlan,
        error: Error,
    ) -> Error {
        match fresh {
            FreshPlan::None => error,
            FreshPlan::Create(_) | FreshPlan::Created(..) => {
                self.created_record_kept(name, kind, error)
            }
        }
    }

    /// `error`, naming the kept fresh-install record without promising an
    /// in-place retry when the install was interrupted or its outcome is
    /// uncertain.
    fn with_created_note_stopped(
        &self,
        name: &SandboxName,
        kind: RuntimeKind,
        fresh: &FreshPlan,
        error: Error,
    ) -> Error {
        match fresh {
            FreshPlan::None => error,
            FreshPlan::Create(_) | FreshPlan::Created(..) => {
                let path = self.fresh_install_record(name);
                Error::Session {
                    what: format!("{error}. {}", created_record_left_note_stopped(kind, &path)),
                }
            }
        }
    }

    /// Once the runtime is recorded, removes the fresh-install record this
    /// install relies on, `record`, only while it still holds its bytes:
    /// taken aside to a name of this attempt's own, checked, and removed,
    /// then the folder synced. A record that is not `record` is put back
    /// and kept; nothing else at or beside the record's name is touched.
    fn remove_fresh_record(
        &self,
        name: &SandboxName,
        record: &FreshInstallRecord,
        attempt_id: &str,
        ops: &mut FreshInstallOps,
    ) -> Result<()> {
        let path = self.fresh_install_record(name);
        let cannot = |what: String| Error::Session {
            what: format!(
                "enclos cannot remove the fresh-install record {}: {what}",
                path.display()
            ),
        };
        let dir = self
            .open_sandbox_folder(name)
            .map_err(|e| cannot(e.to_string()))?;
        match remove_record(&dir, attempt_id, record.format().as_bytes(), ops) {
            Ok(Removal::Removed | Removal::Absent) => Ok(()),
            Ok(Removal::RemovedUnsynced(e)) => Err(Error::Session {
                what: format!(
                    "enclos removed the fresh-install record {}, but could not sync its folder ({e}): a crash could bring it back",
                    path.display()
                ),
            }),
            Ok(Removal::Kept(why)) => Err(cannot(format!(
                "it is not the one this install relies on ({why}). {}",
                self.record_state(name)
            ))),
            Err(e) => Err(cannot(format!("{e}. {}", self.record_state(name)))),
        }
    }
}

/// The fresh-install record's name in the sandbox's folder. Every other
/// entry an attempt writes or takes aside there is named
/// `fresh-install-init.<attempt>.<what>`, after the attempt that owns it.
const RECORD: &str = "fresh-install-init";

/// Marker written in the sandbox's folder right before a runtime installer
/// spawns and removed only once the installer ends without interruption.
const INSTALL_IN_PROGRESS: &str = "install-in-progress";

fn parse_install_marker_runtime(bytes: &[u8]) -> Option<RuntimeKind> {
    let text = std::str::from_utf8(bytes).ok()?;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("runtime=") {
            return value.trim().parse().ok();
        }
    }
    None
}

/// The most a fresh-install record holds; one larger is not enclos's.
const MAX_RECORD: u64 = 4096;

/// The most an installer receipt holds: a nonce and a newline.
const MAX_RECEIPT: u64 = 256;

/// The prefix of the sandbox's folder entries that hold the settings while
/// enclos makes them, before it moves them into the home.
const STAGING: &str = "fresh-staging-";

/// What a file or folder is, its device and inode, compared to tell
/// whether an entry is still the one enclos made or read.
type FileId = (i128, i128);

fn file_id(stat: &rustix::fs::Stat) -> FileId {
    use crate::runtime::home::wide;
    (wide(stat.st_dev), wide(stat.st_ino))
}

fn id_of(fd: impl AsFd) -> std::io::Result<FileId> {
    Ok(file_id(&rustix::fs::fstat(fd)?))
}

/// What `name` in `dir` is, without following a link: its identity and
/// type, or None when nothing is there.
fn entry_of(dir: &File, name: &str) -> std::io::Result<Option<(FileId, FileType)>> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some((
            file_id(&stat),
            FileType::from_raw_mode(stat.st_mode),
        ))),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Opens the sandbox home inside the sandbox's folder `dir`, without
/// following a link at its name.
fn open_home_in(dir: &File) -> std::io::Result<File> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(File::from(rustix::fs::openat(
        dir,
        "home",
        flags,
        Mode::empty(),
    )?))
}

/// The plain file `name` in `dir`, opened without following a link and
/// without waiting, checked through its descriptor and read no further than
/// `max`, with its identity: None when nothing is there. A link, anything
/// that is not a plain file, or a larger file is an error.
fn read_entry(dir: &File, name: &str, max: u64) -> std::io::Result<Option<(Vec<u8>, FileId)>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err(std::io::Error::other("it is a link")),
        Err(e) => return Err(e.into()),
    };
    let stat = rustix::fs::fstat(&fd)?;
    if !FileType::from_raw_mode(stat.st_mode).is_file() {
        return Err(std::io::Error::other("it is not a plain file"));
    }
    let mut bytes = Vec::new();
    File::from(fd).take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(std::io::Error::other(format!(
            "it is larger than {max} bytes"
        )));
    }
    Ok(Some((bytes, file_id(&stat))))
}

/// Removes `name` from `dir` only while it is still the entry `id`, and
/// says whether it did. The check and the removal are two steps: what the
/// trust model admits between them is said where this is used.
fn remove_if_same(
    dir: &File,
    name: &str,
    id: FileId,
    ops: &mut FreshInstallOps,
) -> std::io::Result<bool> {
    match entry_of(dir, name)? {
        Some((now, _)) if now == id => {
            ops.unlink(dir, name)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Every `fresh-install-init.*` entry in the sandbox's folder `dir`: what
/// an attempt that did not finish left while it wrote, replaced or removed
/// the record. Every install that reads the record refuses while any is
/// there.
fn leftover_entries(dir: &File) -> std::io::Result<Vec<String>> {
    let prefix = format!("{RECORD}.");
    let mut left = Vec::new();
    for entry in rustix::fs::Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy();
        if name.starts_with(&prefix) {
            left.push(name.into_owned());
        }
    }
    left.sort();
    Ok(left)
}

/// How [`publish_file`] ended.
enum Published {
    /// The file is at its name, and is the one written.
    Done,
    /// Something was at the name already, and is kept as it is.
    Taken,
}

/// Writes `bytes` whole to a new file `temp` in `dir`, created with
/// `O_EXCL` and synced, then moves it to the record's name without
/// replacing anything, and checks that the record's name is that file. The
/// caller syncs `dir`. A file of `temp`'s that is not moved is removed
/// while it is still the one written.
fn publish_file(
    dir: &File,
    temp: &str,
    bytes: &[u8],
    at: FreshStep,
    ops: &mut FreshInstallOps,
) -> std::io::Result<Published> {
    ops.fresh_step(at, Path::new(RECORD))?;
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut file = File::from(rustix::fs::openat(
        dir,
        temp,
        flags,
        Mode::from_raw_mode(0o600),
    )?);
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    let id = id_of(&file)?;
    if let Err(e) = written {
        let _ = remove_if_same(dir, temp, id, ops);
        return Err(e);
    }
    match rustix::fs::renameat_with(dir, temp, dir, RECORD, RenameFlags::NOREPLACE) {
        Ok(()) => {}
        Err(Errno::EXIST) => {
            let _ = remove_if_same(dir, temp, id, ops);
            return Ok(Published::Taken);
        }
        Err(e) => {
            let _ = remove_if_same(dir, temp, id, ops);
            return Err(e.into());
        }
    }
    match entry_of(dir, RECORD)? {
        Some((now, _)) if now == id => Ok(Published::Done),
        _ => Err(std::io::Error::other(
            "what was moved to the record's name is not the file enclos wrote, and is kept as it is",
        )),
    }
}

/// How [`claim_record`] ended.
enum Claimed {
    /// No record was there.
    Absent,
    /// The record, holding the bytes expected, is at the claim's name.
    Ours(FileId),
    /// The record is not the one expected: put back, or kept at the claim's
    /// name when it could not be, which this says.
    NotOurs(String),
}

/// Takes the record aside, moving it to `claim`, a name of the claiming
/// attempt's own, without replacing anything; then reads it there, without
/// following a link, and checks that it holds `expected`. Moved first, it
/// cannot be replaced at its name between the check and what the caller
/// does next. One that does not hold `expected` is moved back when nothing
/// took its place meanwhile, and otherwise left at `claim`.
fn claim_record(
    dir: &File,
    claim: &str,
    expected: &[u8],
    ops: &mut FreshInstallOps,
) -> std::io::Result<Claimed> {
    ops.fresh_step(FreshStep::RecordClaim, Path::new(RECORD))?;
    match rustix::fs::renameat_with(dir, RECORD, dir, claim, RenameFlags::NOREPLACE) {
        Ok(()) => {}
        Err(Errno::NOENT) => return Ok(Claimed::Absent),
        Err(e) => return Err(e.into()),
    }
    let why = match read_entry(dir, claim, MAX_RECORD) {
        Ok(Some((bytes, id))) if bytes == expected => return Ok(Claimed::Ours(id)),
        Ok(Some(_)) => "it does not hold what this install wrote or read".to_owned(),
        Ok(None) => "it was gone once taken aside".to_owned(),
        Err(e) => format!("it cannot be read as a plain file ({e})"),
    };
    Ok(Claimed::NotOurs(put_back(dir, claim, why)))
}

/// Moves `claim` back to the record's name without replacing anything, and
/// says where the record is kept, after `why`.
fn put_back(dir: &File, claim: &str, why: String) -> String {
    match rustix::fs::renameat_with(dir, claim, dir, RECORD, RenameFlags::NOREPLACE) {
        Ok(()) => format!("{why}; it is kept as it is"),
        Err(Errno::NOENT) => why,
        Err(e) => format!("{why}; it is kept as {claim}, as it could not be put back ({e})"),
    }
}

/// How [`remove_record`] ended.
enum Removal {
    /// No record was there.
    Absent,
    /// Removed, and its folder synced.
    Removed,
    /// Removed, and its folder could not be synced: a crash could bring it
    /// back.
    RemovedUnsynced(std::io::Error),
    /// Not the record expected, and kept, as this says.
    Kept(String),
}

/// Removes the record when it holds `expected`, under the serialization of
/// the install lock: taken aside to `fresh-install-init.<attempt>.removing`
/// ([`claim_record`]), removed there while it is still the file read, and
/// its folder synced. Anything else is kept.
fn remove_record(
    dir: &File,
    attempt: &str,
    expected: &[u8],
    ops: &mut FreshInstallOps,
) -> std::io::Result<Removal> {
    let claim = format!("{RECORD}.{attempt}.removing");
    let id = match claim_record(dir, &claim, expected, ops)? {
        Claimed::Absent => return Ok(Removal::Absent),
        Claimed::NotOurs(why) => return Ok(Removal::Kept(why)),
        Claimed::Ours(id) => id,
    };
    match remove_if_same(dir, &claim, id, ops) {
        Ok(true) => {}
        Ok(false) => {
            return Ok(Removal::Kept(format!(
                "{claim} changed once taken aside, and is kept as it is"
            )));
        }
        Err(e) => {
            return Err(std::io::Error::other(put_back(dir, &claim, e.to_string())));
        }
    }
    Ok(match ops.sync_dir(dir) {
        Ok(()) => Removal::Removed,
        Err(e) => Removal::RemovedUnsynced(e),
    })
}

/// Why [`replace_record`] did not leave the record replaced and durable.
enum Transition {
    /// The record was not replaced, or what is there cannot be shown to be
    /// the replacement: as said, and as [`Engine::record_state`] reads it.
    NotDone(String),
    /// Replaced, and its folder could not be synced: a crash could put the
    /// record it replaced back.
    Unsynced(std::io::Error),
}

/// Replaces the record holding `was`, this attempt's own, with one holding
/// `now`: `now` written whole to `fresh-install-init.<attempt>.created` and
/// synced; the record taken aside to `fresh-install-init.<attempt>.intent`
/// and checked ([`claim_record`]); `now` moved to the record's name without
/// replacing anything and checked to be that file; the record taken aside
/// removed while it is still the file read; then the folder synced, once,
/// for both. A record that is not `was` is put back and kept. A stop in
/// between leaves the attempt's own entries beside the record, which every
/// later install refuses until a person inspects them.
fn replace_record(
    dir: &File,
    attempt: &str,
    was: &[u8],
    now: &[u8],
    ops: &mut FreshInstallOps,
) -> std::result::Result<(), Transition> {
    let not_done = |e: &dyn std::fmt::Display| Transition::NotDone(e.to_string());
    let temp = format!("{RECORD}.{attempt}.created");
    let claim = format!("{RECORD}.{attempt}.intent");
    ops.fresh_step(FreshStep::RecordCreated, Path::new(RECORD))
        .map_err(|e| not_done(&e))?;
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut file = File::from(
        rustix::fs::openat(dir, temp.as_str(), flags, Mode::from_raw_mode(0o600))
            .map_err(|e| not_done(&e))?,
    );
    let new_id = id_of(&file).map_err(|e| not_done(&e))?;
    let drop_temp = |ops: &mut FreshInstallOps| {
        let _ = remove_if_same(dir, &temp, new_id, ops);
    };
    if let Err(e) = file.write_all(now).and_then(|()| file.sync_all()) {
        drop_temp(ops);
        return Err(not_done(&e));
    }
    let old_id = match claim_record(dir, &claim, was, ops) {
        Ok(Claimed::Ours(id)) => id,
        Ok(Claimed::Absent) => {
            drop_temp(ops);
            return Err(not_done(&"the record enclos wrote was gone"));
        }
        Ok(Claimed::NotOurs(why)) => {
            drop_temp(ops);
            return Err(not_done(&format!(
                "the record is not the one enclos wrote: {why}"
            )));
        }
        Err(e) => {
            drop_temp(ops);
            return Err(not_done(&e));
        }
    };
    if let Err(e) = rustix::fs::renameat_with(dir, &temp, dir, RECORD, RenameFlags::NOREPLACE) {
        let back = put_back(
            dir,
            &claim,
            format!("moving the new record into place failed ({e})"),
        );
        drop_temp(ops);
        return Err(not_done(&back));
    }
    match entry_of(dir, RECORD) {
        Ok(Some((id, _))) if id == new_id => {}
        Ok(_) => {
            return Err(not_done(
                &"what is at the record's name is not the file enclos wrote, and is kept as it is",
            ));
        }
        Err(e) => return Err(not_done(&e)),
    }
    match remove_if_same(dir, &claim, old_id, ops) {
        Ok(true) => {}
        Ok(false) => {
            return Err(not_done(&format!(
                "{claim} changed once taken aside, and is kept as it is"
            )));
        }
        Err(e) => {
            return Err(not_done(&format!(
                "the record replaced, taken aside as {claim}, could not be removed ({e})"
            )));
        }
    }
    ops.sync_dir(dir).map_err(Transition::Unsynced)
}

/// Creates `settings` in the sandbox home, inside the sandbox's folder
/// `sandbox`, through descriptors and without following a link anywhere
/// below that folder. The trust boundary: the sandbox's folder outside its
/// home is written only by enclos, serialized by the install lock, and by
/// the host's user, who is assumed not to act on enclos's own staging names
/// there; the home is written by the sandbox and by the host's user, and
/// nothing about it is assumed.
///
/// So the folder and file are made in a staging folder of the attempt's own
/// in the sandbox's folder, not in the home: the folder with `mkdirat`,
/// opened without following a link and found empty; the file in it with
/// `O_EXCL`, written whole and synced; the folder synced. Then the staging
/// folder is moved into the home under the settings' folder's name, which
/// replaces nothing (`renameat2(RENAME_NOREPLACE)`, `renameatx_np
/// (RENAME_EXCL)` on macOS), and the home synced. Last, through the
/// descriptors enclos made them with, the home's entry is checked to be
/// that folder, holding that file alone, with those bytes, and the home's
/// own entry to be the home opened. A file system that cannot move without
/// replacing, or any failure, stops it; nothing falls back to a write that
/// could replace what another writer put there, and nothing another writer
/// put in the home is removed.
fn create_settings(
    sandbox: &File,
    shown_home: &Path,
    settings: &FreshSettings,
    attempt_id: &str,
    ops: &mut FreshInstallOps,
) -> std::result::Result<(), NotCreated> {
    let folder = settings.folder;
    let unknown =
        |what: &str, e: &dyn std::fmt::Display| NotCreated::Unknown(format!("{what} ({e})"));
    let home = open_home_in(sandbox)
        .map_err(|e| NotCreated::Nothing(format!("enclos cannot open the sandbox home ({e})")))?;
    match entry_of(&home, folder) {
        Ok(None) => {}
        Ok(Some(_)) => {
            return Err(NotCreated::Nothing(format!(
                "~/{folder} exists in the sandbox home"
            )));
        }
        Err(e) => {
            return Err(NotCreated::Nothing(format!(
                "enclos cannot read what is at ~/{folder} ({e})"
            )));
        }
    }
    let staging = format!("{STAGING}{attempt_id}");
    step(ops, FreshStep::Folder, shown_home, || {
        rustix::fs::mkdirat(sandbox, staging.as_str(), Mode::from_raw_mode(0o700))
            .map_err(Into::into)
    })
    .map_err(|e| NotCreated::Nothing(format!("making its staging folder failed ({e})")))?;
    // Until it is moved into the home, a failure leaves nothing at the
    // settings' folder: the staging folder is removed when it is still
    // what enclos made, and otherwise named.
    let mut made: Option<(File, FileId)> = None;
    let mut file_made: Option<FileId> = None;
    let nothing = |why: String,
                   made: &Option<(File, FileId)>,
                   file: Option<FileId>,
                   ops: &mut FreshInstallOps| {
        let left = discard_staging(sandbox, &staging, made, settings.file, file, ops);
        NotCreated::Nothing(match left {
            None => why,
            Some(left) => format!("{why}; {left}"),
        })
    };
    let dir = match step(ops, FreshStep::OpenFolder, shown_home, || {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        Ok(File::from(rustix::fs::openat(
            sandbox,
            staging.as_str(),
            flags,
            Mode::empty(),
        )?))
    }) {
        Ok(dir) => dir,
        Err(e) => {
            return Err(nothing(
                format!("opening its staging folder failed ({e})"),
                &made,
                None,
                ops,
            ));
        }
    };
    let dir_id = match id_of(&dir) {
        Ok(id) => id,
        Err(e) => {
            return Err(nothing(
                format!("reading its staging folder failed ({e})"),
                &made,
                None,
                ops,
            ));
        }
    };
    made = Some((dir, dir_id));
    let dir = &made.as_ref().expect("just made").0;
    match entries_of(dir) {
        Ok(names) if names.is_empty() => {}
        Ok(_) => {
            return Err(nothing(
                "its staging folder held something not enclos's once made".into(),
                &made,
                None,
                ops,
            ));
        }
        Err(e) => {
            return Err(nothing(
                format!("reading its staging folder failed ({e})"),
                &made,
                None,
                ops,
            ));
        }
    }
    let file = step(ops, FreshStep::Temp, shown_home, || {
        let flags =
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut file = File::from(rustix::fs::openat(
            dir,
            settings.file,
            flags,
            Mode::from_raw_mode(0o600),
        )?);
        file_made = Some(id_of(&file)?);
        file.write_all(settings.contents.as_bytes())?;
        Ok(file)
    });
    let file = match file {
        Ok(file) => file,
        Err(e) => {
            return Err(nothing(
                format!("writing the settings failed ({e})"),
                &made,
                file_made,
                ops,
            ));
        }
    };
    if let Err(e) = step(ops, FreshStep::SyncTemp, shown_home, || file.sync_all()) {
        return Err(nothing(
            format!("syncing the settings failed ({e})"),
            &made,
            file_made,
            ops,
        ));
    }
    if let Err(e) = step(ops, FreshStep::SyncFolder, shown_home, || {
        rustix::fs::fsync(dir).map_err(Into::into)
    }) {
        return Err(nothing(
            format!("syncing its staging folder failed ({e})"),
            &made,
            file_made,
            ops,
        ));
    }
    let published = step(ops, FreshStep::Publish, shown_home, || {
        rustix::fs::renameat_with(
            sandbox,
            staging.as_str(),
            &home,
            folder,
            RenameFlags::NOREPLACE,
        )
        .map_err(Into::into)
    });
    if let Err(e) = published {
        // A rename that failed did not happen; what is at the folder's name
        // now is checked all the same before anything is said of it.
        if let Ok(Some((id, _))) = entry_of(&home, folder)
            && id == dir_id
        {
            return Err(unknown(
                &format!(
                    "moving its folder into the home as ~/{folder} reported a failure, yet it is there"
                ),
                &e,
            ));
        }
        let why = match e.raw_os_error().map(Errno::from_raw_os_error) {
            Some(Errno::EXIST | Errno::NOTEMPTY) => format!(
                "~/{folder} appeared in the sandbox home before enclos could put its own there, and is kept as it is"
            ),
            Some(Errno::XDEV) => format!(
                "the sandbox home is on another file system than the sandbox's folder, where enclos makes the settings before moving them in ({e})"
            ),
            Some(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP) => format!(
                "the file system cannot move a folder into the sandbox home without replacing what is there ({e}), and enclos does not fall back to a move that could"
            ),
            _ => format!("moving its folder into the home as ~/{folder} failed ({e})"),
        };
        return Err(nothing(why, &made, file_made, ops));
    }
    step(ops, FreshStep::SyncHome, shown_home, || {
        rustix::fs::fsync(&home).map_err(Into::into)
    })
    .map_err(|e| unknown("syncing the sandbox home failed", &e))?;
    step(ops, FreshStep::Verify, shown_home, || Ok(()))
        .map_err(|e| unknown("checking what it made failed", &e))?;
    verify_settings(sandbox, &home, dir, dir_id, &file, settings).map_err(NotCreated::Unknown)
}

/// The names in the open folder `dir`, but `.` and `..`.
fn entries_of(dir: &File) -> std::io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(dir)? {
        let entry = entry?;
        if !crate::runtime::home::is_dot(entry.file_name()) {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    Ok(names)
}

/// After a fresh install's settings stopped before their folder was moved
/// into the home: removes the settings' file from the staging folder, and
/// that folder from the sandbox's folder, each only while it is still the
/// one enclos made, an emptied folder only. What is left is said, for the
/// caller's error; None when nothing is.
fn discard_staging(
    sandbox: &File,
    staging: &str,
    made: &Option<(File, FileId)>,
    file: &str,
    file_made: Option<FileId>,
    ops: &mut FreshInstallOps,
) -> Option<String> {
    let Some((dir, dir_id)) = made else {
        // Made and never opened: kept, as enclos cannot say it is its own.
        return match entry_of(sandbox, staging) {
            Ok(None) => None,
            _ => Some(format!(
                "its staging folder {staging}, in the sandbox's folder, is kept as it is"
            )),
        };
    };
    if let Some(id) = file_made
        && !matches!(remove_if_same(dir, file, id, ops), Ok(true))
    {
        return Some(format!(
            "its staging folder {staging}, in the sandbox's folder, is kept as it is"
        ));
    }
    let removed = match entry_of(sandbox, staging) {
        Ok(Some((id, _))) if id == *dir_id => {
            rustix::fs::unlinkat(sandbox, staging, AtFlags::REMOVEDIR).is_ok()
        }
        Ok(None) => true,
        _ => false,
    };
    (!removed)
        .then(|| format!("its staging folder {staging}, in the sandbox's folder, is kept as it is"))
}

/// After the staging folder was moved into the home: that the home's entry
/// `settings.folder` is still the folder `dir` enclos made, holding the
/// file `file` alone, with the settings' bytes and one name, and that the
/// sandbox's `home` is still the home opened; or what is not.
fn verify_settings(
    sandbox: &File,
    home: &File,
    dir: &File,
    dir_id: FileId,
    file: &File,
    settings: &FreshSettings,
) -> std::result::Result<(), String> {
    let folder = settings.folder;
    let failed = |what: &str, e: &dyn std::fmt::Display| format!("{what} ({e})");
    let home_id = id_of(home).map_err(|e| failed("reading the sandbox home failed", &e))?;
    match entry_of(sandbox, "home") {
        Ok(Some((id, kind))) if id == home_id && kind == FileType::Directory => {}
        Ok(_) => return Err("the sandbox home was replaced while enclos made the settings".into()),
        Err(e) => return Err(failed("reading the sandbox home failed", &e)),
    }
    match entry_of(home, folder) {
        Ok(Some((id, kind))) if id == dir_id && kind == FileType::Directory => {}
        Ok(_) => {
            return Err(format!(
                "~/{folder} is not the folder enclos made once moved into the home, and is kept as it is"
            ));
        }
        Err(e) => return Err(failed(&format!("reading ~/{folder} failed"), &e)),
    }
    let stat = rustix::fs::fstat(file).map_err(|e| failed("reading the settings failed", &e))?;
    match entry_of(dir, settings.file) {
        Ok(Some((id, kind))) if id == file_id(&stat) && kind == FileType::RegularFile => {}
        Ok(_) => {
            return Err(format!(
                "~/{folder}/{} is not the file enclos made, and is kept as it is",
                settings.file
            ));
        }
        Err(e) => return Err(failed(&format!("reading ~/{folder} failed"), &e)),
    }
    match entries_of(dir) {
        Ok(names) if names == [settings.file] => {}
        Ok(_) => {
            return Err(format!(
                "~/{folder} holds something not enclos's, kept as it is"
            ));
        }
        Err(e) => return Err(failed(&format!("reading ~/{folder} failed"), &e)),
    }
    let mut bytes = vec![0; settings.contents.len() + 1];
    let read = rustix::io::pread(file, &mut bytes, 0)
        .map_err(|e| failed("reading the settings back failed", &e))?;
    if stat.st_nlink != 1
        || read != settings.contents.len()
        || &bytes[..read] != settings.contents.as_bytes()
    {
        return Err(format!(
            "~/{folder}/{} does not hold what enclos wrote, alone under one name, and is kept as it is",
            settings.file
        ));
    }
    Ok(())
}

/// Runs `work`, the step `at` of creating fresh settings in `home`, unless
/// the tests' hook fails it first.
fn step<T>(
    ops: &mut FreshInstallOps,
    at: FreshStep,
    home: &Path,
    work: impl FnOnce() -> std::io::Result<T>,
) -> std::io::Result<T> {
    ops.fresh_step(at, home)?;
    work()
}

/// Syncs the sandbox's folder before a `created` record in it is relied on
/// at planning ([`Engine::read_fresh_install`]). The tests can fail it.
fn plan_sync(dir: &File) -> std::io::Result<()> {
    #[cfg(test)]
    if PLAN_SYNC_FAILS.with(std::cell::Cell::get) {
        return Err(std::io::Error::other("injected planning sync failure"));
    }
    dir.sync_all()
}

#[cfg(test)]
thread_local! {
    /// Makes [`plan_sync`] fail on this thread, as a folder that cannot be
    /// synced would.
    pub(super) static PLAN_SYNC_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Which of the inputs a policy is resolved from, other than the sandbox's
/// `policy.toml` and the runtime's layer, differ between `was` and `now`.
fn changed_inputs(was: &PolicyInputs, now: &PolicyInputs) -> Vec<&'static str> {
    let mut changed = Vec::new();
    if was.enclos_version != now.enclos_version {
        changed.push("its version");
    }
    if was.defaults != now.defaults {
        changed.push("its built-in defaults");
    }
    if was.template != now.template || was.template_hash != now.template_hash {
        changed.push("its template");
    }
    changed
}

#[cfg(not(test))]
struct FreshInstallOps;

#[cfg(not(test))]
impl FreshInstallOps {
    fn real() -> Self {
        Self
    }

    fn sync_dir(&mut self, dir: &File) -> std::io::Result<()> {
        dir.sync_all()
    }

    fn unlink(&mut self, dir: &File, name: &str) -> std::io::Result<()> {
        rustix::fs::unlinkat(dir, name, AtFlags::empty()).map_err(Into::into)
    }

    fn fresh_step(&mut self, _at: FreshStep, _home: &Path) -> std::io::Result<()> {
        Ok(())
    }

    fn has_pending_policy(&mut self, state: &dyn StateStore, name: &SandboxName) -> Result<bool> {
        Ok(state.pending_policy(name)?.is_some())
    }

    fn after_prepare(&mut self, _engine: &Engine, _name: &SandboxName) -> Result<()> {
        Ok(())
    }

    fn before_spawn(&mut self, _engine: &Engine, _name: &SandboxName) -> Result<()> {
        Ok(())
    }

    fn after_installer(&mut self, _engine: &Engine, _name: &SandboxName) -> Result<()> {
        Ok(())
    }

    fn installer_command(&mut self, command: SandboxCommand) -> SandboxCommand {
        command
    }

    fn after_installer_exit(&mut self, _engine: &Engine, _name: &SandboxName) {}

    fn before_recording_runtime(&mut self, _engine: &Engine, _name: &SandboxName) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
pub(super) type InstallerCommandHook = Box<dyn FnMut(SandboxCommand) -> SandboxCommand>;
#[cfg(test)]
pub(super) type ExitHook = Box<dyn FnMut(&Engine, &SandboxName)>;
#[cfg(test)]
pub(super) type SyncDirHook = Box<dyn FnMut(&File) -> std::io::Result<()>>;
#[cfg(test)]
pub(super) type UnlinkHook = Box<dyn FnMut(&File, &str) -> std::io::Result<()>>;
#[cfg(test)]
pub(super) type FreshStepHook = Box<dyn FnMut(FreshStep, &Path) -> std::io::Result<()>>;
#[cfg(test)]
pub(super) type CheckPendingPolicyHook = Box<dyn FnMut(&SandboxName) -> Result<bool>>;
#[cfg(test)]
pub(super) type PhaseHook = Box<dyn FnMut(&Engine, &SandboxName) -> Result<()>>;

#[cfg(test)]
pub(super) struct FreshInstallOps {
    pub(super) sync_dir: SyncDirHook,
    /// Removes the entry, the second argument, from the open folder, the
    /// first: a fresh-install record taken aside, a temporary record, a
    /// receipt or a staged file, each only once checked to be enclos's.
    pub(super) unlink: UnlinkHook,
    /// Called right before each step of creating fresh settings and of
    /// writing their record, with the sandbox home or the record's folder:
    /// an error is that step failing; what it does to the files is another
    /// writer's doing; a panic is the process dying.
    pub(super) fresh_step: Option<FreshStepHook>,
    pub(super) check_pending_policy: Option<CheckPendingPolicyHook>,
    /// Called once the install's first phase is saved, before the
    /// installer's session starts; an error here stops the install there,
    /// as a process that died would.
    pub(super) after_prepare: Option<PhaseHook>,
    pub(super) before_spawn: Option<PhaseHook>,
    pub(super) after_installer: Option<PhaseHook>,
    /// Replaces the command the installer session runs, as a backend's
    /// wrapper that runs something other than enclos's install script would.
    pub(super) installer_command: Option<InstallerCommandHook>,
    /// Called once the installer session ended with exit 0, before enclos
    /// looks for the installer's receipt; a panic here is the process dying.
    pub(super) after_installer_exit: Option<ExitHook>,
    /// Called under the state lock right before the runtime is recorded as
    /// installed; an error here is that write failing.
    pub(super) before_recording_runtime: Option<PhaseHook>,
}

#[cfg(test)]
impl FreshInstallOps {
    pub(super) fn real() -> Self {
        Self {
            sync_dir: Box::new(|dir| dir.sync_all()),
            unlink: Box::new(|dir, name| {
                rustix::fs::unlinkat(dir, name, AtFlags::empty()).map_err(Into::into)
            }),
            fresh_step: None,
            check_pending_policy: None,
            after_prepare: None,
            before_spawn: None,
            after_installer: None,
            installer_command: None,
            after_installer_exit: None,
            before_recording_runtime: None,
        }
    }

    fn before_recording_runtime(&mut self, engine: &Engine, name: &SandboxName) -> Result<()> {
        match &mut self.before_recording_runtime {
            Some(hook) => hook(engine, name),
            None => Ok(()),
        }
    }

    fn installer_command(&mut self, command: SandboxCommand) -> SandboxCommand {
        match &mut self.installer_command {
            Some(hook) => hook(command),
            None => command,
        }
    }

    fn after_installer_exit(&mut self, engine: &Engine, name: &SandboxName) {
        if let Some(hook) = &mut self.after_installer_exit {
            hook(engine, name);
        }
    }

    fn sync_dir(&mut self, dir: &File) -> std::io::Result<()> {
        (self.sync_dir)(dir)
    }

    fn unlink(&mut self, dir: &File, name: &str) -> std::io::Result<()> {
        (self.unlink)(dir, name)
    }

    fn fresh_step(&mut self, at: FreshStep, home: &Path) -> std::io::Result<()> {
        match &mut self.fresh_step {
            Some(hook) => hook(at, home),
            None => Ok(()),
        }
    }

    fn has_pending_policy(&mut self, state: &dyn StateStore, name: &SandboxName) -> Result<bool> {
        if let Some(check) = &mut self.check_pending_policy {
            check(name)
        } else {
            Ok(state.pending_policy(name)?.is_some())
        }
    }

    fn after_prepare(&mut self, engine: &Engine, name: &SandboxName) -> Result<()> {
        if let Some(hook) = &mut self.after_prepare {
            hook(engine, name)
        } else {
            Ok(())
        }
    }

    fn before_spawn(&mut self, engine: &Engine, name: &SandboxName) -> Result<()> {
        if let Some(hook) = &mut self.before_spawn {
            hook(engine, name)
        } else {
            Ok(())
        }
    }

    fn after_installer(&mut self, engine: &Engine, name: &SandboxName) -> Result<()> {
        if let Some(hook) = &mut self.after_installer {
            hook(engine, name)
        } else {
            Ok(())
        }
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
            n if self.first => changes.push(format!(
                "once {kind} is recorded as installed, allow the {n} destinations it needs in sandbox {name}, as a new policy version: {}",
                self.added.join(", ")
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
        match &self.fresh {
            FreshPlan::Create(s) => changes.push(format!(
                "before the installer runs, create ~/{}/{} in sandbox {name}, setting {} to {} and nothing else, without replacing anything; enclos does not write it again, whatever the installer or a person does to it",
                s.folder, s.file, s.setting, s.value
            )),
            FreshPlan::Created(s, _) => changes.push(format!(
                "leave ~/{}/{}, which an earlier install created, as it is",
                s.folder, s.file
            )),
            FreshPlan::None => {}
        }
        changes.push(match (self.first, self.added.is_empty()) {
            (false, _) => format!(
                "run the installer in sandbox {name} under that policy, in this terminal, and record {kind} as its runtime if the installer exits 0"
            ),
            (true, true) => format!(
                "run the installer in sandbox {name} under its policy v{} as it is, in this terminal, and record {kind} as its runtime if the installer exits 0",
                self.active
            ),
            (true, false) => format!(
                "run the installer in sandbox {name} under its policy v{} as it is, in this terminal, and record {kind} as its runtime if the installer exits 0. enclos allows no destination for an installer alone, as it cannot hold one to the installer nor take it back from a connection already open, so the installer reaches only what v{} allows, which does not list {}; if it needs one of them, allow it first with `enclos policy allow`",
                self.active,
                self.active,
                self.added.join(", ")
            ),
        });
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
///
/// The refusal's "nothing was changed" covers only the sandbox's logical
/// state and the runtime update.
pub(super) fn refuse_partly_started(
    name: &SandboxName,
    state: &SandboxState,
    installed: bool,
) -> Result<()> {
    let SandboxState::Failed { reason } = state else {
        return Ok(());
    };
    if awaits_repair(state) {
        return Err(Error::Session {
            what: format!(
                "sandbox {name} is recorded failed ({reason}), so it was not updated and nothing was changed in the sandbox's logical state or runtime update: services it ran are not all back, and an update would take it for a stopped sandbox and not put them back. Run `enclos sandbox start {name}` to put its services back as a whole, or `enclos sandbox stop {name}` to remove them, then run `enclos runtime update {name}` again."
            ),
        });
    }
    if !installed {
        return Ok(());
    }
    Err(Error::Session {
        what: format!(
            "sandbox {name} is recorded failed ({reason}) with services of it installed, so it was not updated and nothing was changed in the sandbox's logical state or runtime update: an update would remove them and, as it starts again only the services of a sandbox recorded running, would not install them again. Run `enclos sandbox start {name}` to put its services back as a whole, or `enclos sandbox stop {name}` to remove them, then run `enclos runtime update {name}` again."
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_plan_still_holds_only_when_replan_matches_frozen_decision() {
        let settings = FreshSettings {
            folder: ".openclaw",
            file: "openclaw.json",
            contents: "{}",
            setting: "browser.extensionRelay.allowLegacyAuth",
            value: "false",
        };
        let record = |attempt: &str| FreshInstallRecord {
            runtime: RuntimeKind::OpenClaw,
            instance_id: "inst-1".into(),
            attempt_id: attempt.into(),
            phase: FreshInstallPhase::Created,
        };
        let create = FreshPlan::Create(settings);
        let created_same = FreshPlan::Created(settings, record("attempt-1"));
        let created_other = FreshPlan::Created(settings, record("attempt-2"));

        assert!(FreshPlan::None.still_holds(&FreshPlan::None, "attempt-1"));
        assert!(!FreshPlan::None.still_holds(&create, "attempt-1"));
        assert!(create.still_holds(&created_same, "attempt-1"));
        assert!(!create.still_holds(&created_other, "attempt-1"));
        assert!(created_same.still_holds(&created_same, "attempt-2"));
        assert!(!created_same.still_holds(&created_other, "attempt-2"));
    }
}
