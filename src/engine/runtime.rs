//! The engine's runtime calls: install a runtime in a sandbox (design §9
//! "Runtime adapter"). What the install puts beside the home is in
//! `staging.rs`, and a runtime's agents are in `agents.rs`. Logging it in is
//! the runtime's own command, through `enclos connect` (ADR 0024).

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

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
use crate::model::policy::PolicyVersion;
use crate::model::runtime::{RuntimeKind, RuntimeVersion};
use crate::model::sandbox::{BackendKind, SandboxName, SandboxRecord};
use crate::policy::file::PolicyFile;
use crate::runtime::{FreshDefaults, RuntimeAdapter, SandboxCommand, adapter};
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
    /// After a fresh install, a fresh-install default enclos did not set
    /// because the runtime's settings already held another value, as a
    /// person who set it after an earlier attempt failed leaves it: kept as
    /// it is, and said ([`FreshDefaults::Kept`]). None otherwise.
    pub kept: Option<String>,
    /// After a failed fresh install, the fresh-install record it left saying
    /// the installer was about to start: enclos cannot tell whether the
    /// installer ran, so the next install refuses the record until a person
    /// inspects the home and removes it. None otherwise.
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

    /// What [`InstallEnd::record_left`] means for the next install, as a
    /// person reads it: None when no record was left.
    pub fn record_left_note(&self, name: &SandboxName) -> Option<String> {
        self.record_left
            .as_deref()
            .map(|path| started_record_left_note(name, self.kind, path))
    }
}

/// Says that an install kept its `started` fresh-install record at `path`,
/// and what a person does before installing `kind` again.
fn started_record_left_note(name: &SandboxName, kind: RuntimeKind, path: &Path) -> String {
    format!(
        "enclos kept the fresh-install record {}, which says the installer was about to start: enclos did not see the installer succeed and cannot tell whether it ran, so the next `enclos runtime install {kind} --sandbox {name}` refuses that record. Inspect the sandbox home with `enclos connect {name}`, then remove {} before installing again (removing it makes the install treat {kind}'s files there as pre-existing, and set no fresh-install default)",
        path.display(),
        path.display()
    )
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
    /// Durable identity of the sandbox instance being installed into.
    instance_id: String,
    /// Whether this is a genuinely fresh install (no prior runtime recorded
    /// and no pre-existing native state in the home) with fresh-install
    /// initialization commands to run before recording the runtime.
    fresh_install: bool,
    /// Whether an earlier attempt on this sandbox instance left a
    /// `succeeded` record for this runtime: its installer ran to completion
    /// here.
    fresh_install_recorded: bool,
    /// A valid foreign-runtime record already on disk, if any, preserving its
    /// exact bytes so rollback or crash recovery can restore it verbatim.
    prior_foreign: Option<PriorForeign>,
}

/// Phase of a durable v2 fresh-install provenance record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FreshInstallPhase {
    /// Written before temporary policy save and before spawning the installer:
    /// the installer has not run yet.
    Prepared,
    /// Durably established immediately before the backend's wrapper is
    /// spawned to run the installer. Neither this record nor a wrapper that
    /// was spawned shows the installer ran: enclos may stop before the
    /// spawn, and the wrapper may fail or exit before the installer starts.
    /// Left by an attempt that did not see its installer succeed, it proves
    /// no ownership of the home's files, and a retry refuses it rather than
    /// guess.
    Started,
    /// Durably established only after this attempt's installer session
    /// exited 0 within its time limit and enclos read the attempt's
    /// [`InstallerReceipt`], before fresh-install initialization: the
    /// installer ran to completion in this sandbox instance, so its
    /// runtime's files in the home are its own. A zero exit without the
    /// receipt is not enough. Only this phase is fresh-install provenance
    /// for a later attempt.
    Succeeded,
}

impl FreshInstallPhase {
    fn as_str(self) -> &'static str {
        match self {
            FreshInstallPhase::Prepared => "prepared",
            FreshInstallPhase::Started => "started",
            FreshInstallPhase::Succeeded => "succeeded",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "prepared" => Some(FreshInstallPhase::Prepared),
            "started" => Some(FreshInstallPhase::Started),
            "succeeded" => Some(FreshInstallPhase::Succeeded),
            _ => None,
        }
    }
}

/// Structured v2 fresh-install provenance record bound to a sandbox instance
/// and install attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FreshInstallV2 {
    pub(super) runtime: RuntimeKind,
    pub(super) instance_id: String,
    pub(super) attempt_id: String,
    pub(super) phase: FreshInstallPhase,
    /// Exact bytes of a prior foreign record this attempt replaced, carried
    /// through every phase so recovery after a crash in `Prepared` restores
    /// them verbatim and a refused `Started` record still holds them.
    pub(super) prior_bytes: Option<Vec<u8>>,
}

impl FreshInstallV2 {
    pub(super) fn format(&self) -> String {
        let mut out = format!(
            "v2\nruntime={}\ninstance={}\nattempt={}\nphase={}\n",
            self.runtime,
            self.instance_id,
            self.attempt_id,
            self.phase.as_str(),
        );
        if let Some(prior) = &self.prior_bytes {
            out.push_str("prior_hex=");
            out.push_str(&encode_hex(prior));
            out.push('\n');
        }
        out
    }
}

/// What a fresh install's installer command writes in the home only once
/// the installer itself exited 0 ([`Engine::stage_install`]): a file named
/// for the attempt, holding a nonce given to that session alone. It, not the
/// session's exit status, is the evidence that lets the attempt record
/// `succeeded`.
pub(super) struct InstallerReceipt {
    /// Its file's name in the sandbox home.
    pub(super) file_name: String,
    pub(super) nonce: String,
}

/// A valid prior foreign-runtime record read from disk, keeping its exact
/// bytes so rollback restores them verbatim rather than re-serializing.
#[derive(Clone)]
struct PriorForeign {
    kind: RuntimeKind,
    bytes: Vec<u8>,
}

enum PriorFreshInstall {
    /// A `succeeded` v2 record for this sandbox instance and runtime: an
    /// earlier attempt's installer ran to completion here.
    MatchingSucceeded,
    /// A prepared v2 record for this sandbox instance (installer never ran).
    Prepared,
    /// A valid record naming another runtime.
    Foreign(PriorForeign),
}

enum ParsedFreshInstall {
    Uncommitted,
    Invalid,
    Legacy {
        kind: RuntimeKind,
        bytes: Vec<u8>,
    },
    V2 {
        record: FreshInstallV2,
        bytes: Vec<u8>,
    },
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
        // Recover any interrupted prior install (prepared record or leftover
        // temporary runtime destinations) before planning so temporary
        // destinations cannot remain indefinitely and prepared records never
        // bypass fresh-home checks.
        self.recover_interrupted_install(by, name, ops)?;
        let plan = self.plan_install(name, runtime)?;
        let expected_instance_id = plan.instance_id.clone();
        if confirm == Confirm::Ask && !plan.also.is_empty() {
            return Err(needs_confirmation(kind, name, &plan.also));
        }
        // A fresh install names its attempt now, so that its installer
        // command can leave the receipt that shows the installer itself ran
        // to exit 0: the session's own exit status does not show that.
        let attempt = match plan.fresh_install && !plan.fresh_install_recorded {
            false => None,
            true => {
                let named = |e: std::io::Error| Error::Session {
                    what: format!("cannot name install attempt for sandbox {name}: {e}"),
                };
                let id = new_id().map_err(named)?;
                let receipt = InstallerReceipt {
                    file_name: format!(".enclos-installer-{id}"),
                    nonce: new_id().map_err(named)?,
                };
                Some((id, receipt))
            }
        };
        let receipt = attempt.as_ref().map(|(_, receipt)| receipt);
        // Outside the lock: a download takes long and changes no state. The
        // installer lands beside the home, where the sandbox cannot write.
        let (command, sha256) = self.stage_install(name, runtime, receipt)?;
        let command = ops.installer_command(command);
        let target = format!("{name} {kind}");
        let mut prepared_handle: Option<File> = None;
        let mut prepared_attempt_id: Option<String> = None;
        let mut prepared_prior: Option<PriorForeign> = None;
        let (version, fresh_install) = self.write(
            by,
            "runtime install",
            Some(target.clone()),
            |(v, _): &(PolicyVersion, bool)| {
                format!("policy v{}, installer sha256 {sha256}", v.version)
            },
            |lock| {
                self.verify_sandbox_instance(name, kind, &expected_instance_id)?;
                // Checked again under the lock: the policy may have changed.
                let plan = self.plan_install(name, runtime)?;
                if confirm == Confirm::Ask && !plan.also.is_empty() {
                    return Err(needs_confirmation(kind, name, &plan.also));
                }
                // Write a `prepared` record first: one that cannot be written
                // leaves the policy as it was. An earlier attempt's matching
                // `succeeded` record is already on disk and left untouched. A
                // `prepared` record does not claim the installer ran and is
                // rolled back if syncing its folder or saving the policy fails,
                // restoring any prior foreign-runtime record verbatim.
                let mut written_record = None;
                let mut attempt_id = None;
                if plan.fresh_install && !plan.fresh_install_recorded {
                    // The command was staged without a receipt: it could not
                    // show that its installer ran, so nothing starts.
                    let Some((id, _)) = attempt.as_ref() else {
                        return Err(Error::Session {
                            what: format!(
                                "the sandbox home of {name} changed while the {kind} installer was downloaded, so enclos cannot tell whether this install is a fresh one; nothing was changed. Run `enclos runtime install {kind} --sandbox {name}` again"
                            ),
                        });
                    };
                    let id = id.clone();
                    let v2 = FreshInstallV2 {
                        runtime: kind,
                        instance_id: expected_instance_id.clone(),
                        attempt_id: id.clone(),
                        phase: FreshInstallPhase::Prepared,
                        prior_bytes: plan.prior_foreign.as_ref().map(|p| p.bytes.clone()),
                    };
                    let mut _phase1_rolled_back = false;
                    written_record = Some(self.record_pending_fresh_install(
                        lock,
                        name,
                        &v2,
                        plan.prior_foreign.as_ref(),
                        ops,
                        &mut _phase1_rolled_back,
                    )?);
                    attempt_id = Some(id);
                }
                let saved =
                    self.save_policy_for_runtime(lock, by, name, &plan.overrides, Some(kind));
                let version = match saved {
                    Ok(version) => {
                        prepared_handle = written_record;
                        prepared_attempt_id = attempt_id;
                        prepared_prior = plan.prior_foreign;
                        version
                    }
                    Err(error) => {
                        if let Some(record_file) = written_record {
                            return Err(self.rollback_pending_fresh_install(
                                name,
                                kind,
                                plan.prior_foreign.as_ref(),
                                record_file,
                                error,
                                ops,
                            ));
                        }
                        return Err(error);
                    }
                };
                Ok((version, plan.fresh_install))
            },
        )?;
        ops.after_prepare(self, name)?;
        let mut spawned = false;
        let mut pre_spawn_rolled_back = false;
        let ran = self.run_in_sandbox_for_install(
            by,
            name,
            command,
            "runtime installer",
            deadline,
            |lock, record| {
                if record.instance_id != expected_instance_id {
                    return Err(Error::Session {
                        what: format!(
                            "sandbox {name} was recreated as a different instance while installing {kind}; stopping without attaching state to the new instance"
                        ),
                    });
                }
                ops.before_spawn(self, name)?;
                let Some(attempt_id) = prepared_attempt_id.as_ref() else {
                    return Ok(());
                };
                // The prior record this attempt replaced stays in every phase,
                // so no crash point loses its exact bytes.
                let v2 = FreshInstallV2 {
                    runtime: kind,
                    instance_id: expected_instance_id.clone(),
                    attempt_id: attempt_id.clone(),
                    phase: FreshInstallPhase::Started,
                    prior_bytes: prepared_prior.as_ref().map(|p| p.bytes.clone()),
                };
                // Durably establish `started` immediately before spawning
                // the wrapper, so no installer write to the home can precede
                // recovery state. It claims only that the installer may run:
                // enclos may stop before the spawn, and the wrapper may fail
                // before the installer starts, so a retry refuses it.
                match self.record_pending_fresh_install(
                    lock,
                    name,
                    &v2,
                    prepared_prior.as_ref(),
                    ops,
                    &mut pre_spawn_rolled_back,
                ) {
                    Ok(file) => {
                        prepared_handle = Some(file);
                    }
                    Err(err) => {
                        if pre_spawn_rolled_back {
                            prepared_handle = None;
                        }
                        return Err(err);
                    }
                }
                ops.after_started(self, name)
            },
            &mut spawned,
        );
        // Whether this attempt left its own `started` record, which a failure
        // from here keeps: the wrapper was spawned, and enclos cannot tell
        // whether the installer inside it ran.
        let started_left = prepared_attempt_id.is_some() && spawned;
        let (end, timed_out) = match ran {
            Ok(ran) => {
                drop(prepared_handle);
                ran
            }
            Err(e) => {
                if !spawned {
                    // The wrapper was never spawned, so nothing ran in the
                    // home. Roll back any record this attempt wrote and revoke
                    // temporary runtime destinations.
                    let err = if !pre_spawn_rolled_back
                        && let Some(record_file) = prepared_handle.take()
                    {
                        self.rollback_pending_fresh_install(
                            name,
                            kind,
                            prepared_prior.as_ref(),
                            record_file,
                            e,
                            ops,
                        )
                    } else {
                        e
                    };
                    let undo =
                        self.undo_install(by, name, kind, &expected_instance_id, &err.to_string());
                    return Err(match (err, undo) {
                        (err, Ok(_)) => err,
                        (Error::CleanupFailed { error, left }, Err(undo_err)) => {
                            Error::CleanupFailed {
                                error,
                                left: format!(
                                    "{left}; and temporary {kind} policy destinations could not be revoked ({undo_err})"
                                ),
                            }
                        }
                        (err, Err(undo_err)) => Error::CleanupFailed {
                            error: Box::new(err),
                            left: format!(
                                "temporary {kind} policy destinations could not be revoked ({undo_err})"
                            ),
                        },
                    });
                }
                drop(prepared_handle);
                if let Some(receipt) = receipt {
                    self.discard_installer_receipt(name, receipt);
                }
                self.undo_install(by, name, kind, &expected_instance_id, &e.to_string())?;
                return Err(match started_left {
                    true => self.started_record_left(name, kind, e),
                    false => e,
                });
            }
        };
        // Told to end, it failed, even if it then exited 0: it may have
        // trapped TERM and stopped halfway.
        let stopped_after = limit.filter(|_| timed_out);
        if end.exit != 0 || stopped_after.is_some() {
            // A failed session does not show whether the installer ran: the
            // wrapper may have failed before it. This attempt's `started`
            // record stays as it is, and is said.
            let mut failed = InstallEnd {
                kind,
                end,
                installed: false,
                recorded: None,
                policy: 0,
                login: runtime.login(),
                stopped_after,
                version: None,
                kept: None,
                record_left: started_left.then(|| self.fresh_install_record(name)),
            };
            // Told to end after it exited 0, it may have written its receipt.
            if let Some(receipt) = receipt {
                self.discard_installer_receipt(name, receipt);
            }
            let why = format!("the installer {}", failed.ended());
            (failed.policy, failed.recorded) =
                self.undo_install(by, name, kind, &expected_instance_id, &why)?;
            return Ok(Planned::Done(failed));
        }
        // The session exited 0. That alone does not show that the installer
        // ran: the backend's wrapper may exit 0 without running enclos's
        // install script. The receipt that script writes only once the
        // installer itself exited 0, holding the nonce this attempt gave it,
        // does. Without it `started` stays, which a retry refuses.
        match (prepared_attempt_id.as_ref(), receipt) {
            (Some(_), receipt) => {
                ops.after_installer_exit(self, name);
                let taken = match receipt {
                    Some(receipt) => self.take_installer_receipt(name, receipt),
                    None => Err("its command was staged without a receipt".to_owned()),
                };
                if let Err(why) = taken {
                    let what = format!(
                        "the {kind} installer session in sandbox {name} exited 0, but {why}, so enclos cannot tell whether the installer ran"
                    );
                    let (policy, _) =
                        self.undo_install(by, name, kind, &expected_instance_id, &what)?;
                    let e = Error::Session {
                        what: format!(
                            "{what}. Nothing was recorded as installed, and policy v{policy} is without {kind}'s destinations"
                        ),
                    };
                    return Err(self.started_record_left(name, kind, e));
                }
            }
            // Planned as fresh, then found not to be under the lock: the
            // receipt is not needed.
            (None, Some(receipt)) => {
                self.discard_installer_receipt(name, receipt);
            }
            (None, None) => {}
        }
        // Only now does the record become provenance, so that a retry after
        // a failed fresh-install initialization still owes the defaults. One
        // that cannot be published leaves `started`, which a retry refuses.
        if let Some(attempt_id) = prepared_attempt_id.as_ref() {
            let succeeded = FreshInstallV2 {
                runtime: kind,
                instance_id: expected_instance_id.clone(),
                attempt_id: attempt_id.clone(),
                phase: FreshInstallPhase::Succeeded,
                prior_bytes: prepared_prior.as_ref().map(|p| p.bytes.clone()),
            };
            let published = self
                .verify_sandbox_instance(name, kind, &expected_instance_id)
                .and_then(|_| self.publish_succeeded_fresh_install(name, &succeeded, ops));
            if let Err(e) = published {
                let (policy, _) =
                    self.undo_install(by, name, kind, &expected_instance_id, &e.to_string())?;
                let e = Error::WithContext {
                    what: format!(
                        "{e}. Nothing was recorded as installed, and policy v{policy} is without {kind}'s destinations"
                    ),
                    error: Box::new(e),
                };
                return Err(self.started_record_left(name, kind, e));
            }
        }
        let mut kept = None;
        if fresh_install {
            let found = match runtime.fresh_defaults(&self.sandbox_home(name)) {
                Ok(found) => found,
                Err(why) => {
                    let msg = format!(
                        "cannot read {kind}'s settings ({why}) before initializing fresh defaults"
                    );
                    let (policy, _) =
                        self.undo_install(by, name, kind, &expected_instance_id, &msg)?;
                    return Err(Error::Session {
                        what: format!(
                            "enclos cannot read {kind}'s settings in sandbox {name} ({why}) after the installer ran, so it cannot verify fresh defaults. Nothing was recorded as installed, and policy v{policy} is without {kind}'s destinations. Inspect the sandbox home with `enclos connect {name}`, then run `enclos runtime install {kind} --sandbox {name}` again"
                        ),
                    });
                }
            };
            // Set by an earlier attempt: nothing to do. Set otherwise by a
            // person, after an earlier attempt failed: theirs, kept as it is
            // and said, never replaced.
            if let FreshDefaults::Kept(what) = found {
                kept = Some(what);
            } else if found == FreshDefaults::Absent {
                for init in runtime.after_fresh_install() {
                    let shown_init = init.shown();
                    let init_ran = match deadline {
                        None => self
                            .run_in_sandbox(by, name, init, "runtime fresh-install init")
                            .map(|end| (end, false)),
                        Some(deadline) => self.run_in_sandbox_within(
                            by,
                            name,
                            init,
                            "runtime fresh-install init",
                            deadline,
                        ),
                    };
                    match init_ran {
                        Ok((ended, false)) if ended.exit == 0 => {}
                        Ok((ended, init_timed_out)) => {
                            let why = if init_timed_out {
                                format!(
                                    "`{shown_init}` did not finish within the install's time limit"
                                )
                            } else {
                                format!("`{shown_init}` exited with {}", ended.exit)
                            };
                            let (policy, _) =
                                self.undo_install(by, name, kind, &expected_instance_id, &why)?;
                            return Err(Error::Session {
                                what: format!(
                                    "{why} while initializing fresh {kind} defaults in sandbox {name}: its output above says why. Nothing was recorded as installed, and policy v{policy} is without {kind}'s destinations. Fix the cause, then run `enclos runtime install {kind} --sandbox {name}` again"
                                ),
                            });
                        }
                        Err(e) => {
                            self.undo_install(
                                by,
                                name,
                                kind,
                                &expected_instance_id,
                                &e.to_string(),
                            )?;
                            return Err(e);
                        }
                    }
                }
            }
        }
        ops.after_installer(self, name)?;
        self.write(
            by,
            "runtime installed",
            Some(target),
            |_| match &kept {
                Some(what) => {
                    format!("recorded; fresh-install default not set, as {what}: kept as it is")
                }
                None => "recorded".to_owned(),
            },
            |lock| {
                let mut record = self.verify_sandbox_instance(name, kind, &expected_instance_id)?;
                record.runtime = Some(kind);
                self.state.put(lock, &record)?;
                // Recorded: a failure from here says so. The record is not
                // read again while a runtime is recorded.
                let cleared = self.clear_pending_fresh_install(name, ops);
                // A change made while the installer ran was resolved without
                // the runtime's destinations, as it was not recorded yet.
                match (self.resolve_with_runtime(lock, by, name), cleared) {
                    (Ok(()), Ok(())) => Ok(()),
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
                    (Ok(()), Err(error)) => {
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
            kept,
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
        let may_be_fresh = record.runtime.is_none() && !runtime.after_fresh_install().is_empty();
        let prior_fresh_install = if may_be_fresh {
            self.read_pending_fresh_install(name, &record.instance_id, kind)?
        } else {
            None
        };
        let fresh_install_recorded = matches!(
            prior_fresh_install,
            Some(PriorFreshInstall::MatchingSucceeded)
        );
        let prior_foreign = match prior_fresh_install {
            Some(PriorFreshInstall::Foreign(foreign)) => Some(foreign),
            _ => None,
        };
        let fresh_install = if fresh_install_recorded {
            true
        } else if may_be_fresh {
            runtime
                .is_fresh_home(&self.sandbox_home(name))
                .map_err(|why| Error::Session {
                    what: format!(
                        "enclos cannot read {kind}'s state in sandbox {name} ({why}), so it cannot tell whether native settings already exist. Look at the sandbox home with `enclos connect {name}` first"
                    ),
                })?
        } else {
            false
        };
        Ok(InstallPlan {
            overrides,
            active: active.version.version,
            added,
            listens: asks && listening && !active.snapshot.policy.net.listen,
            listen_kept_off: asks && !listening,
            also,
            proxy_runs: self.proxy_runs(name)?,
            backend: record.backend,
            instance_id: record.instance_id,
            fresh_install,
            fresh_install_recorded,
            prior_foreign,
        })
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
                None => format!("{why}; policy v{} without {kind}'s destinations", v.version),
            },
            |lock| {
                let record = self.verify_sandbox_instance(name, kind, expected_instance_id)?;
                // A change saved as pending while the installer ran stays
                // pending.
                Ok((self.resolve_again(lock, by, name)?, record.runtime))
            },
        )?;
        Ok((version.version, recorded))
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
        let path = self.install_lock_path(name);
        let file = match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(Error::Session {
                    what: format!(
                        "enclos cannot check the runtime install lock {}: {e}",
                        path.display()
                    ),
                });
            }
        };
        match file.try_lock() {
            Ok(()) => Ok(()),
            Err(TryLockError::WouldBlock) => Err(Error::Session {
                what: format!(
                    "sandbox {name} has a runtime install in progress; wait for it to finish before removing the sandbox"
                ),
            }),
            Err(TryLockError::Error(e)) => Err(Error::Session {
                what: format!(
                    "enclos cannot check the runtime install lock {}: {e}",
                    path.display()
                ),
            }),
        }
    }

    /// Removes any fresh-install provenance files when a sandbox is removed
    /// with `--keep-data`, so a later sandbox created with the same name
    /// cannot inherit stale provenance. If removal fails or a crash intervenes,
    /// the new sandbox's distinct `instance_id` still fails closed.
    pub(super) fn clear_fresh_install_on_remove(&self, name: &SandboxName) {
        let path = self.fresh_install_record(name);
        let mut removed_any = false;
        for file in [path.with_extension("new"), path.clone()] {
            match std::fs::remove_file(&file) {
                Ok(()) => removed_any = true,
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    crate::notes::say(&format!(
                        "cannot remove fresh-install record {}: {e}",
                        file.display()
                    ));
                }
            }
        }
        if removed_any
            && let Some(folder) = path.parent()
            && let Err(e) = File::open(folder).and_then(|dir| dir.sync_all())
        {
            crate::notes::say(&format!(
                "cannot sync sandbox folder {} after removing fresh-install record: {e}",
                folder.display()
            ));
        }
    }

    /// Recovers state left by an interrupted prior install on this sandbox
    /// instance once the exclusive `install.lock` is held:
    /// - a `prepared` record (whose installer never started) is removed, or
    ///   restored to its exact prior foreign bytes if it replaced one;
    /// - temporary runtime destinations left active in SQLite while no runtime
    ///   is recorded are revoked by re-resolving policy without a runtime.
    fn recover_interrupted_install(
        &self,
        by: &Actor,
        name: &SandboxName,
        ops: &mut FreshInstallOps,
    ) -> Result<()> {
        let Some(record) = self.state.get(name)? else {
            return Ok(());
        };
        if record.runtime.is_some() {
            return Ok(());
        }
        let prepared = self.read_prepared_for_instance(name, &record.instance_id)?;
        let active_has_adapter = self
            .state
            .active_policy(name)?
            .is_some_and(|(_, snap)| snap.inputs.adapter.is_some());
        if prepared.is_none() && !active_has_adapter {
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
                let mut actions = Vec::new();
                if let Some(prior_bytes) =
                    self.read_prepared_for_instance(name, &record.instance_id)?
                {
                    self.recover_prepared_record(name, prior_bytes.as_deref(), ops)?;
                    actions.push("cleared interrupted prepared fresh-install record");
                }
                if self
                    .state
                    .active_policy(name)?
                    .is_some_and(|(_, snap)| snap.inputs.adapter.is_some())
                {
                    self.resolve_again(lock, by, name)?;
                    actions.push("revoked leftover temporary runtime destinations");
                }
                Ok(if actions.is_empty() {
                    "nothing to recover".to_owned()
                } else {
                    actions.join("; ")
                })
            },
        )?;
        Ok(())
    }

    /// Returns `Ok(Some(prior_bytes))` if `fresh-install-init` exists and is a
    /// v2 `Prepared` record belonging to `instance_id`; `Ok(None)` otherwise
    /// (leaving invalid, uncommitted, started, or foreign-instance records
    /// untouched for `plan_install` to evaluate or fail closed on).
    fn read_prepared_for_instance(
        &self,
        name: &SandboxName,
        instance_id: &str,
    ) -> Result<Option<Option<Vec<u8>>>> {
        let path = self.fresh_install_record(name);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Ok(None),
        };
        match parse_fresh_install_record(&bytes) {
            ParsedFreshInstall::V2 { record, .. }
                if record.instance_id == instance_id
                    && record.phase == FreshInstallPhase::Prepared =>
            {
                Ok(Some(record.prior_bytes))
            }
            _ => Ok(None),
        }
    }

    fn recover_prepared_record(
        &self,
        name: &SandboxName,
        prior_bytes: Option<&[u8]>,
        ops: &mut FreshInstallOps,
    ) -> Result<()> {
        let path = self.fresh_install_record(name);
        let part = path.with_extension("new");
        let folder = path
            .parent()
            .expect("the record is in the sandbox's folder");
        let failed = |what: &str, e: std::io::Error| Error::Session {
            what: format!(
                "enclos cannot {what} for interrupted fresh-install record {}: {e}",
                path.display()
            ),
        };
        match prior_bytes {
            Some(prev) => {
                let mut restored = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&part)
                    .map_err(|e| failed("restore prior bytes", e))?;
                restored
                    .write_all(prev)
                    .and_then(|()| restored.sync_all())
                    .map_err(|e| failed("restore prior bytes", e))?;
                drop(restored);
                ops.rename_file(&part, &path)
                    .map_err(|e| failed("restore prior bytes", e))?;
                File::open(folder)
                    .and_then(|dir| ops.sync_dir(&dir))
                    .map_err(|e| failed("sync folder after restoring prior record", e))?;
            }
            None => {
                let _ = ops.remove_file(&part);
                match ops.remove_file(&path) {
                    Ok(()) => {
                        File::open(folder)
                            .and_then(|dir| ops.sync_dir(&dir))
                            .map_err(|e| failed("sync folder after removing record", e))?;
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(failed("remove prepared record", e)),
                }
            }
        }
        Ok(())
    }

    /// The sandbox's home folder, which is `~` for everything that runs in it.
    pub fn sandbox_home(&self, name: &SandboxName) -> PathBuf {
        self.layout.sandbox_home(name.as_str())
    }

    /// The fresh-install record: a file beside the sandbox home, in the
    /// sandbox's folder, which the host writes and the sandbox cannot,
    /// naming the runtime whose fresh install began there and has not been
    /// recorded yet. It outlives a failed or interrupted attempt, so that a
    /// retry still sets the fresh-install defaults although that attempt's
    /// installer left native files in the home.
    pub(super) fn fresh_install_record(&self, name: &SandboxName) -> PathBuf {
        self.layout
            .sandbox_dir(name.as_str())
            .join("fresh-install-init")
    }

    /// Reads the fresh-install record for sandbox instance `instance_id`.
    /// Only a v2 `succeeded` record bound to this exact `instance_id` and
    /// `kind` establishes fresh-install provenance: an earlier attempt saw
    /// its installer exit 0 here. A `prepared` record for this instance never
    /// proves the installer ran. A same-runtime `started` record (left by an
    /// attempt that stopped or failed before seeing its installer succeed,
    /// whether or not its wrapper was spawned), an uncommitted, malformed or
    /// wrong-instance record, or an unowned legacy same-runtime record fails
    /// closed, is left as it is, and demands inspection rather than
    /// guessing. A foreign-runtime record is
    /// returned with its exact bytes preserved so rollback can restore it
    /// verbatim.
    fn read_pending_fresh_install(
        &self,
        name: &SandboxName,
        instance_id: &str,
        kind: RuntimeKind,
    ) -> Result<Option<PriorFreshInstall>> {
        let path = self.fresh_install_record(name);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(Error::Session {
                    what: format!(
                        "enclos cannot read the fresh-install record {}: {e}, so it cannot tell whether {kind}'s files in the sandbox home predate enclos",
                        path.display()
                    ),
                });
            }
        };
        match parse_fresh_install_record(&bytes) {
            ParsedFreshInstall::Uncommitted => Err(Error::Session {
                what: format!(
                    "the fresh-install record {} was left uncommitted after a failed rollback, so enclos cannot tell whether {kind}'s files in the sandbox home predate enclos. Remove {} before installing again if no prior fresh install ran there (removing it makes the install treat existing files as pre-existing, and set no fresh-install default)",
                    path.display(),
                    path.display()
                ),
            }),
            ParsedFreshInstall::Invalid => Err(Error::Session {
                what: format!(
                    "the fresh-install record {} does not name a runtime, and enclos writes it only whole, so something else changed it. enclos cannot tell whether {kind}'s files in the sandbox home predate enclos. Look at it and put back what was there; removing it makes the install treat those files as pre-existing, and set no fresh-install default",
                    path.display()
                ),
            }),
            ParsedFreshInstall::Legacy {
                kind: recorded,
                bytes,
            } => {
                if recorded == kind {
                    Err(Error::Session {
                        what: format!(
                            "the fresh-install record {} does not establish sandbox-instance and started-attempt ownership for {kind}, so enclos cannot prove whether an earlier installer ran in this sandbox instance. Inspect the sandbox home with `enclos connect {name}` and remove {} before installing again (removing it makes the install treat existing files as pre-existing, and set no fresh-install default)",
                            path.display(),
                            path.display()
                        ),
                    })
                } else {
                    Ok(Some(PriorFreshInstall::Foreign(PriorForeign {
                        kind: recorded,
                        bytes,
                    })))
                }
            }
            ParsedFreshInstall::V2 { record, bytes } => {
                if record.instance_id != instance_id {
                    return Err(Error::Session {
                        what: format!(
                            "the fresh-install record {} belongs to another sandbox instance ({}), not this sandbox ({}), so enclos cannot attach its provenance here. Inspect the sandbox home with `enclos connect {name}` and remove {} before installing again (removing it makes the install treat existing files as pre-existing, and set no fresh-install default)",
                            path.display(),
                            record.instance_id,
                            instance_id,
                            path.display()
                        ),
                    });
                }
                match record.phase {
                    FreshInstallPhase::Prepared => Ok(Some(PriorFreshInstall::Prepared)),
                    FreshInstallPhase::Succeeded if record.runtime == kind => {
                        Ok(Some(PriorFreshInstall::MatchingSucceeded))
                    }
                    // Written before the wrapper's spawn and kept by an
                    // attempt that never saw its installer succeed: enclos
                    // may have stopped before the spawn, or the wrapper may
                    // have failed before the installer ran. It proves nothing
                    // about the home's files, and is kept as it is rather
                    // than replaced.
                    FreshInstallPhase::Started if record.runtime == kind => Err(Error::Session {
                        what: format!(
                            "the fresh-install record {} says an earlier install of {kind} in this sandbox was about to start its installer, but enclos never saw that installer succeed, so it cannot tell whether the installer ran at all, nor whether {kind}'s files in the sandbox home are that installer's or were put there otherwise. Inspect the sandbox home with `enclos connect {name}`, then remove {} before installing again (removing it makes the install treat existing files as pre-existing, and set no fresh-install default){}",
                            path.display(),
                            path.display(),
                            self.leftover_receipt_note(name, &record.attempt_id)
                        ),
                    }),
                    FreshInstallPhase::Started | FreshInstallPhase::Succeeded => {
                        Ok(Some(PriorFreshInstall::Foreign(PriorForeign {
                            kind: record.runtime,
                            bytes,
                        })))
                    }
                }
            }
        }
    }

    /// Writes a v2 fresh-install record via a synced temporary file and rename,
    /// opening its folder before the rename and syncing the folder afterwards.
    /// If the post-rename directory sync fails, rolls back to `prior` (or
    /// disarms the newly published file if rollback fails) and sets
    /// `*rolled_back = true`. Returns the open writable handle so a subsequent
    /// policy-save or pre-spawn failure can roll back and, if needed, disarm
    /// it too. Syncing reduces durability windows on normal filesystems without
    /// guaranteeing physical crash durability if power is lost mid-operation.
    fn record_pending_fresh_install(
        &self,
        _lock: &StateLock,
        name: &SandboxName,
        v2: &FreshInstallV2,
        prior: Option<&PriorForeign>,
        ops: &mut FreshInstallOps,
        rolled_back: &mut bool,
    ) -> Result<File> {
        let path = self.fresh_install_record(name);
        let part = path.with_extension("new");
        let failed = |at: &Path, e: std::io::Error| Error::Session {
            what: format!(
                "enclos cannot write the fresh-install record {}: {e}",
                at.display()
            ),
        };
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&part)
            .map_err(|e| failed(&part, e))?;
        file.write_all(v2.format().as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| failed(&part, e))?;
        let folder = path
            .parent()
            .expect("the record is in the sandbox's folder");
        let dir = File::open(folder).map_err(|e| {
            let _ = ops.remove_file(&part);
            failed(folder, e)
        })?;
        ops.rename_file(&part, &path)
            .map_err(|e| failed(&path, e))?;
        if let Err(e) = ops.sync_dir(&dir) {
            *rolled_back = true;
            return Err(self.rollback_pending_fresh_install(
                name,
                v2.runtime,
                prior,
                file,
                failed(folder, e),
                ops,
            ));
        }
        Ok(file)
    }

    /// Replaces this attempt's `started` record with its `succeeded` one once
    /// its installer session exited 0, via a synced temporary file and rename
    /// and a folder sync. Nothing is rolled back: the installer has written
    /// to the home, so the only truthful records are `started` (it may have
    /// run) and `succeeded` (it did). An error leaves `started`. A folder
    /// sync that fails after the rename is said and does not fail the live
    /// install: the record on disk says `succeeded`, and a crash that put
    /// `started` back would only make the next install refuse it.
    fn publish_succeeded_fresh_install(
        &self,
        name: &SandboxName,
        v2: &FreshInstallV2,
        ops: &mut FreshInstallOps,
    ) -> Result<()> {
        let path = self.fresh_install_record(name);
        let part = path.with_extension("new");
        let folder = path
            .parent()
            .expect("the record is in the sandbox's folder");
        let kind = v2.runtime;
        let unpublished = |e: std::io::Error| Error::Session {
            what: format!(
                "the {kind} installer exited 0 in sandbox {name}, but enclos cannot record that in the fresh-install record {} ({e})",
                path.display()
            ),
        };
        let written = (|| -> std::io::Result<File> {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&part)?;
            file.write_all(v2.format().as_bytes())?;
            file.sync_all()?;
            Ok(file)
        })()
        .and_then(|file| File::open(folder).map(|dir| (file, dir)));
        let (_file, dir) = match written {
            Ok(written) => written,
            Err(e) => {
                let _ = ops.remove_file(&part);
                return Err(unpublished(e));
            }
        };
        if let Err(e) = ops.rename_file(&part, &path) {
            let _ = ops.remove_file(&part);
            return Err(unpublished(e));
        }
        if let Err(e) = ops.sync_dir(&dir) {
            crate::notes::say(&format!(
                "the {kind} installer exited 0 in sandbox {name} and enclos recorded that in the fresh-install record {}, but syncing its folder {} failed ({e}): a crash or power loss could put back the record saying the installer was about to start, which the next install would refuse",
                path.display(),
                folder.display()
            ));
        }
        Ok(())
    }

    /// Checks that this attempt's installer receipt is in the home as a
    /// plain file holding the attempt's nonce, and removes it. Says why
    /// when it is not: then nothing shows that the installer ran.
    fn take_installer_receipt(
        &self,
        name: &SandboxName,
        receipt: &InstallerReceipt,
    ) -> std::result::Result<(), String> {
        let home = self.sandbox_home(name);
        let path = home.join(&receipt.file_name);
        let read = super::usage::read_report(&path, &home);
        let left = self.discard_installer_receipt(name, receipt);
        let text = read.map_err(|why| format!("its installer receipt {} {why}", path.display()))?;
        if text != format!("{}\n", receipt.nonce) {
            return Err(format!(
                "its installer receipt {} does not hold what enclos gave the installer session{}",
                path.display(),
                left.map(|why| format!(", and it could not be removed ({why})"))
                    .unwrap_or_default()
            ));
        }
        Ok(())
    }

    /// What a refused `started` record's attempt left in the home: its
    /// installer receipt, if one is there, which a dead attempt leaves when
    /// it stopped after its installer exited 0 and before it checked the
    /// receipt. Empty when there is none.
    fn leftover_receipt_note(&self, name: &SandboxName, attempt_id: &str) -> String {
        // The record is enclos's own, beside the home; a name that is not
        // one enclos gives is not joined to a path.
        if attempt_id.is_empty()
            || !attempt_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'-')
        {
            return String::new();
        }
        let path = self
            .sandbox_home(name)
            .join(format!(".enclos-installer-{attempt_id}"));
        match std::fs::symlink_metadata(&path) {
            Ok(_) => format!(
                ". The sandbox home also holds {}, which that attempt's installer command writes once the installer exits 0: enclos stopped before it read it, it does not show what is in the home now, and no later install reads it. Remove it too",
                path.display()
            ),
            Err(_) => String::new(),
        }
    }

    /// Removes this attempt's installer receipt from the home if it is
    /// there. A receipt that cannot be removed is said, and returned: it
    /// shows nothing to a later attempt, which gives its own nonce.
    fn discard_installer_receipt(
        &self,
        name: &SandboxName,
        receipt: &InstallerReceipt,
    ) -> Option<String> {
        let path = self.sandbox_home(name).join(&receipt.file_name);
        match std::fs::remove_file(&path) {
            Ok(()) => None,
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => {
                crate::notes::say(&format!(
                    "cannot remove the installer receipt {}: {e}",
                    path.display()
                ));
                Some(e.to_string())
            }
        }
    }

    /// `error`, saying that this attempt kept its `started` fresh-install
    /// record because its wrapper was spawned and enclos did not see the
    /// installer succeed, and what that means for the next install.
    fn started_record_left(&self, name: &SandboxName, kind: RuntimeKind, error: Error) -> Error {
        let path = self.fresh_install_record(name);
        Error::WithContext {
            what: format!("{error}. {}", started_record_left_note(name, kind, &path)),
            error: Box::new(error),
        }
    }

    /// Undoes a newly published fresh-install record when directory sync,
    /// policy save, or pre-spawn session start fails before the installer runs:
    /// removes it when there was no prior record, or restores `prior`'s exact
    /// bytes when another runtime's record was there before. Reports cleanup
    /// or folder-sync failures truthfully via [`Error::CleanupFailed`], and if
    /// removing or restoring fails, overwrites the open file handle with
    /// [`FRESH_INSTALL_UNCOMMITTED`] so a retry cannot silently mistake the
    /// leftover record for genuine fresh-install provenance.
    fn rollback_pending_fresh_install(
        &self,
        name: &SandboxName,
        kind: RuntimeKind,
        prior: Option<&PriorForeign>,
        mut record_file: File,
        error: Error,
        ops: &mut FreshInstallOps,
    ) -> Error {
        let path = self.fresh_install_record(name);
        let part = path.with_extension("new");
        let folder = path
            .parent()
            .expect("the record is in the sandbox's folder");
        match prior {
            None => {
                let _ = ops.remove_file(&part);
                match ops.remove_file(&path) {
                    Ok(()) => match File::open(folder).and_then(|dir| ops.sync_dir(&dir)) {
                        Ok(()) => error,
                        Err(sync_err) => Error::CleanupFailed {
                            error: Box::new(error),
                            left: format!(
                                "an unsynced removal of the fresh-install record {} this attempt wrote: the file was removed, but syncing its folder {} failed ({sync_err}), so a crash or power loss could restore the record",
                                path.display(),
                                folder.display()
                            ),
                        },
                    },
                    Err(e) if e.kind() == ErrorKind::NotFound => error,
                    Err(remove_err) => match disarm_fresh_install_record(&mut record_file) {
                        Ok(()) => Error::CleanupFailed {
                            error: Box::new(error),
                            left: format!(
                                "the fresh-install record {} this attempt wrote could not be removed ({remove_err}); enclos marked it uncommitted so a retry will not treat {kind}'s files in the home as its own. Remove {} before installing again",
                                path.display(),
                                path.display()
                            ),
                        },
                        Err(disarm_err) => Error::CleanupFailed {
                            error: Box::new(error),
                            left: format!(
                                "the fresh-install record {} this attempt wrote, although nothing ran in the home: removing it failed ({remove_err}) and marking it uncommitted failed ({disarm_err}). Remove {} before installing again, or the next install treats {kind}'s files in the home as its own",
                                path.display(),
                                path.display()
                            ),
                        },
                    },
                }
            }
            Some(prev) => {
                let prev_kind = prev.kind;
                let restore = (|| -> std::io::Result<()> {
                    let mut restored = OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .mode(0o600)
                        .open(&part)?;
                    restored.write_all(&prev.bytes)?;
                    restored.sync_all()?;
                    drop(restored);
                    ops.rename_file(&part, &path)?;
                    Ok(())
                })();
                match restore {
                    Ok(()) => match File::open(folder).and_then(|dir| ops.sync_dir(&dir)) {
                        Ok(()) => error,
                        Err(sync_err) => Error::CleanupFailed {
                            error: Box::new(error),
                            left: format!(
                                "an unsynced restore of {prev_kind}'s prior fresh-install record {}: the prior record was put back, but syncing its folder {} failed ({sync_err}), so a crash or power loss could leave {kind}'s record in its place",
                                path.display(),
                                folder.display()
                            ),
                        },
                    },
                    Err(restore_err) => {
                        let _ = ops.remove_file(&part);
                        match disarm_fresh_install_record(&mut record_file) {
                            Ok(()) => Error::CleanupFailed {
                                error: Box::new(error),
                                left: format!(
                                    "restoring {prev_kind}'s prior fresh-install record {} failed ({restore_err}); enclos marked {} uncommitted so a retry will not mistake it for {kind}'s fresh install. Restore `{prev_kind}` or remove {} before installing again",
                                    path.display(),
                                    path.display(),
                                    path.display()
                                ),
                            },
                            Err(disarm_err) => Error::CleanupFailed {
                                error: Box::new(error),
                                left: format!(
                                    "restoring {prev_kind}'s prior fresh-install record {} failed ({restore_err}) and marking the new {kind} record uncommitted failed ({disarm_err}). Restore `{prev_kind}` or remove {} before installing again, or the next install treats {kind}'s files in the home as its own",
                                    path.display(),
                                    path.display()
                                ),
                            },
                        }
                    }
                }
            }
        }
    }

    /// Removes the fresh-install record, and any part of one a crash left,
    /// once the runtime is recorded, and syncs the containing folder when a
    /// file was removed.
    fn clear_pending_fresh_install(
        &self,
        name: &SandboxName,
        ops: &mut FreshInstallOps,
    ) -> Result<()> {
        let path = self.fresh_install_record(name);
        let mut removed_any = false;
        for file in [path.with_extension("new"), path.clone()] {
            match ops.remove_file(&file) {
                Ok(()) => removed_any = true,
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(Error::Session {
                        what: format!(
                            "enclos cannot remove the fresh-install record {}: {e}",
                            file.display()
                        ),
                    });
                }
            }
        }
        if removed_any {
            let folder = path
                .parent()
                .expect("the record is in the sandbox's folder");
            File::open(folder)
                .and_then(|dir| ops.sync_dir(&dir))
                .map_err(|e| Error::Session {
                    what: format!(
                        "enclos removed the fresh-install record {}, but syncing its folder {} failed: {e}",
                        path.display(),
                        folder.display()
                    ),
                })?;
        }
        Ok(())
    }
}

/// Written into an open fresh-install record handle when rollback fails after
/// publication, so a subsequent retry cannot silently mistake the leftover
/// record for genuine fresh-install provenance.
const FRESH_INSTALL_UNCOMMITTED: &str = "uncommitted\n";

fn parse_fresh_install_record(bytes: &[u8]) -> ParsedFreshInstall {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return ParsedFreshInstall::Invalid;
    };
    if text == FRESH_INSTALL_UNCOMMITTED {
        return ParsedFreshInstall::Uncommitted;
    }
    if let Some(rest) = text.strip_prefix("v2\n") {
        let Some(body) = rest.strip_suffix('\n') else {
            return ParsedFreshInstall::Invalid;
        };
        let mut runtime: Option<RuntimeKind> = None;
        let mut instance_id: Option<String> = None;
        let mut attempt_id: Option<String> = None;
        let mut phase: Option<FreshInstallPhase> = None;
        let mut prior_bytes: Option<Vec<u8>> = None;
        for line in body.split('\n') {
            let Some((key, val)) = line.split_once('=') else {
                return ParsedFreshInstall::Invalid;
            };
            match key {
                "runtime" if runtime.is_none() => {
                    let Ok(parsed) = val.parse::<RuntimeKind>() else {
                        return ParsedFreshInstall::Invalid;
                    };
                    runtime = Some(parsed);
                }
                "instance" if instance_id.is_none() && !val.is_empty() => {
                    instance_id = Some(val.to_owned());
                }
                "attempt" if attempt_id.is_none() && !val.is_empty() => {
                    attempt_id = Some(val.to_owned());
                }
                "phase" if phase.is_none() => {
                    let Some(parsed) = FreshInstallPhase::parse(val) else {
                        return ParsedFreshInstall::Invalid;
                    };
                    phase = Some(parsed);
                }
                "prior_hex" if prior_bytes.is_none() => {
                    let Some(decoded) = decode_hex(val) else {
                        return ParsedFreshInstall::Invalid;
                    };
                    prior_bytes = Some(decoded);
                }
                _ => return ParsedFreshInstall::Invalid,
            }
        }
        let (Some(runtime), Some(instance_id), Some(attempt_id), Some(phase)) =
            (runtime, instance_id, attempt_id, phase)
        else {
            return ParsedFreshInstall::Invalid;
        };
        return ParsedFreshInstall::V2 {
            record: FreshInstallV2 {
                runtime,
                instance_id,
                attempt_id,
                phase,
                prior_bytes,
            },
            bytes: bytes.to_vec(),
        };
    }
    match text.strip_suffix('\n').map(str::parse::<RuntimeKind>) {
        Some(Ok(kind)) => ParsedFreshInstall::Legacy {
            kind,
            bytes: bytes.to_vec(),
        },
        _ => ParsedFreshInstall::Invalid,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = nibble(bytes[i])?;
        let lo = nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn disarm_fresh_install_record(file: &mut File) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(0))?;
    file.set_len(0)?;
    file.write_all(FRESH_INSTALL_UNCOMMITTED.as_bytes())?;
    file.sync_all()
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

    fn remove_file(&mut self, path: &Path) -> std::io::Result<()> {
        std::fs::remove_file(path)
    }

    fn rename_file(&mut self, from: &Path, to: &Path) -> std::io::Result<()> {
        std::fs::rename(from, to)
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

    fn after_started(&mut self, _engine: &Engine, _name: &SandboxName) -> Result<()> {
        Ok(())
    }

    fn after_installer(&mut self, _engine: &Engine, _name: &SandboxName) -> Result<()> {
        Ok(())
    }

    fn installer_command(&mut self, command: SandboxCommand) -> SandboxCommand {
        command
    }

    fn after_installer_exit(&mut self, _engine: &Engine, _name: &SandboxName) {}
}

#[cfg(test)]
pub(super) type InstallerCommandHook = Box<dyn FnMut(SandboxCommand) -> SandboxCommand>;
#[cfg(test)]
pub(super) type ExitHook = Box<dyn FnMut(&Engine, &SandboxName)>;
#[cfg(test)]
pub(super) type SyncDirHook = Box<dyn FnMut(&File) -> std::io::Result<()>>;
#[cfg(test)]
pub(super) type RemoveFileHook = Box<dyn FnMut(&Path) -> std::io::Result<()>>;
#[cfg(test)]
pub(super) type RenameFileHook = Box<dyn FnMut(&Path, &Path) -> std::io::Result<()>>;
#[cfg(test)]
pub(super) type CheckPendingPolicyHook = Box<dyn FnMut(&SandboxName) -> Result<bool>>;
#[cfg(test)]
pub(super) type PhaseHook = Box<dyn FnMut(&Engine, &SandboxName) -> Result<()>>;

#[cfg(test)]
pub(super) struct FreshInstallOps {
    pub(super) sync_dir: SyncDirHook,
    pub(super) remove_file: RemoveFileHook,
    pub(super) rename_file: RenameFileHook,
    pub(super) check_pending_policy: Option<CheckPendingPolicyHook>,
    pub(super) after_prepare: Option<PhaseHook>,
    pub(super) before_spawn: Option<PhaseHook>,
    /// Called once the `started` record is durable, right before the spawn.
    pub(super) after_started: Option<PhaseHook>,
    pub(super) after_installer: Option<PhaseHook>,
    /// Replaces the command the installer session runs, as a backend's
    /// wrapper that runs something other than enclos's install script would.
    pub(super) installer_command: Option<InstallerCommandHook>,
    /// Called once the installer session ended with exit 0, before enclos
    /// looks for the installer's receipt; a panic here is the process dying.
    pub(super) after_installer_exit: Option<ExitHook>,
}

#[cfg(test)]
impl FreshInstallOps {
    pub(super) fn real() -> Self {
        Self {
            sync_dir: Box::new(|dir| dir.sync_all()),
            remove_file: Box::new(|path| std::fs::remove_file(path)),
            rename_file: Box::new(|from, to| std::fs::rename(from, to)),
            check_pending_policy: None,
            after_prepare: None,
            before_spawn: None,
            after_started: None,
            after_installer: None,
            installer_command: None,
            after_installer_exit: None,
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

    fn remove_file(&mut self, path: &Path) -> std::io::Result<()> {
        (self.remove_file)(path)
    }

    fn rename_file(&mut self, from: &Path, to: &Path) -> std::io::Result<()> {
        (self.rename_file)(from, to)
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

    fn after_started(&mut self, engine: &Engine, name: &SandboxName) -> Result<()> {
        if let Some(hook) = &mut self.after_started {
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
        if self.fresh_install {
            for init in runtime.after_fresh_install() {
                changes.push(format!(
                    "run `{}` in sandbox {name} to initialize fresh {kind} defaults before recording {kind}",
                    init.shown()
                ));
            }
        }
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
