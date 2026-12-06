//! The engine's runtime calls: install a runtime in a sandbox (design §9
//! "Runtime adapter"). What the install puts beside the home is in
//! `staging.rs`, and a runtime's agents are in `agents.rs`. Logging it in is
//! the runtime's own command, through `enclos connect` (ADR 0024).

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
use super::service::STOP_GRACE;
use super::session::{END_WAIT, SessionEnd, spoken};
use super::usage::{Removed, read_report};
use crate::bridge::ids::new_id;
use crate::error::{Error, Result};
use crate::model::audit::Actor;
use crate::model::now;
use crate::model::plan::{Confirm, Plan, Planned};
use crate::model::policy::{PolicyInputs, PolicyVersion};
use crate::model::runtime::{RuntimeKind, RuntimeVersion};
use crate::model::sandbox::{BackendKind, SandboxName, SandboxRecord};
use crate::model::session::SessionKind;
use crate::policy::file::PolicyFile;
use crate::runtime::{
    FreshDefaults, FreshSettings, HomePath, RuntimeAdapter, SandboxCommand, adapter,
};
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

    /// What [`InstallEnd::record_left`] means for the next install, as a
    /// person reads it: None when no record was left.
    pub fn record_left_note(&self, name: &SandboxName) -> Option<String> {
        self.record_left
            .as_deref()
            .map(|path| created_record_left_note(name, self.kind, path))
    }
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
            let plan = self.plan_install(name, runtime)?;
            return Ok(Planned::DryRun(plan.describe(name, runtime)));
        }
        // Verify the sandbox exists before creating or locking files in its folder.
        if self.state.get(name)?.is_none() {
            return Err(Error::NoSuchSandbox {
                name: name.to_string(),
            });
        }
        let _install_lock = self.acquire_install_lock(name)?;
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
        let (command, sha256) = self.stage_install(name, runtime, &receipt)?;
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
                ops.before_spawn(self, name)
            },
            &mut spawned,
        );
        let (end, timed_out) = match ran {
            Ok(ran) => ran,
            Err(e) => {
                if spawned {
                    self.discard_installer_receipt(name, &receipt, ops);
                }
                let e = self.with_created_note(name, kind, &fresh, e);
                return Err(self.undo_install_after(by, name, kind, &expected_instance_id, e));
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
                        what: format!("{why} in sandbox {name}. Nothing was recorded as installed"),
                    };
                    Err(Error::CleanupFailed {
                        error: Box::new(self.with_created_note(name, kind, &fresh, e)),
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
                            "{what}. Nothing was recorded as installed{}",
                            without_destinations(kind, ended)
                        ),
                    };
                    self.with_created_note(name, kind, &fresh, e)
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
            Ok(version) => version,
            // Recorded, the runtime's destinations are its own: the error
            // says what was done. Not recorded, the install's end is
            // recorded with it, and nothing it allowed is in force.
            Err(e) => {
                return Err(match runtime_recorded {
                    true => e,
                    false => {
                        let e = self.with_created_note(name, kind, &fresh, e);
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
        let kind = runtime.kind();
        let target = Some(format!("{name} {kind}"));
        let version = match self.ask_version(by, name, runtime, deadline) {
            Ok(None) => return Ok(None),
            Ok(Some(version)) => version,
            Err(why) => {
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
            return Err("the install's time limit left no time to ask its version".into());
        }
        let _remove = Removed(report.clone());
        let (ended, stopped) = self
            .run_exec_in_sandbox_within(by, name, command, "runtime version", stop)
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

    /// What a person does about a fresh-install record at `path` enclos
    /// will not rely on, at planning.
    fn remove_record_advice(
        name: &SandboxName,
        kind: RuntimeKind,
        path: &Path,
        settings: &FreshSettings,
    ) -> String {
        format!(
            "It is kept as it is, and nothing was changed. Inspect ~/{} with `enclos connect {name}`, then remove {} before installing again: an install that then finds ~/{} treats it as {kind}'s own and creates nothing there",
            settings.folder,
            path.display(),
            settings.folder
        )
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
        let advice = || Self::remove_record_advice(name, kind, &path, settings);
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
                    "an earlier install of a runtime in sandbox {name} left {} beside the fresh-install record {}, while replacing or removing it, so enclos cannot tell what the record says about {kind}'s settings. They are kept as they are, and nothing was changed. Inspect them and ~/{} with `enclos connect {name}`, then remove them and the record before installing again: an install that then finds ~/{} treats it as {kind}'s own and creates nothing there",
                    left.join(", "),
                    path.display(),
                    settings.folder,
                    settings.folder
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
                        "enclos began creating {kind}'s initial settings {shown} in the sandbox home of {name}, but {why}, so it cannot show what it created there. The installer did not run, and nothing else was changed. {}. Every install refuses it until a person inspects ~/{} with `enclos connect {name}` and removes {} (an install that then finds ~/{} treats it as {kind}'s own and creates nothing there)",
                        self.record_state(name),
                        settings.folder,
                        path.display(),
                        settings.folder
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

fn needs_confirmation(kind: RuntimeKind, name: &SandboxName, also: &[String]) -> Error {
    Error::NeedsConfirmation {
        what: format!(
            "installing {kind} in sandbox {name} together with {} other changes to its policy ({})",
            also.len(),
            also.join("; ")
        ),
    }
}
