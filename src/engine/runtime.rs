//! The engine's runtime calls: install a runtime in a sandbox (design §9
//! "Runtime adapter"). What the install puts beside the home is in
//! `staging.rs`, and a runtime's agents are in `agents.rs`. Logging it in is
//! the runtime's own command, through `enclos connect` (ADR 0024).

use std::fs::{File, OpenOptions};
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
use crate::model::sandbox::{BackendKind, SandboxName};
use crate::policy::file::PolicyFile;
use crate::runtime::{FreshDefaults, RuntimeAdapter, adapter};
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
    /// Whether this is a genuinely fresh install (no prior runtime recorded
    /// and no pre-existing native state in the home) with fresh-install
    /// initialization commands to run before recording the runtime.
    fresh_install: bool,
    /// Whether an earlier attempt's fresh-install record names this runtime.
    fresh_install_recorded: bool,
    /// The valid fresh-install record already on disk, if any, preserving its
    /// exact bytes so rollback can restore it verbatim.
    prior_fresh_install: Option<PriorFreshInstall>,
}

/// A valid prior fresh-install record read from disk, keeping its exact bytes
/// so rollback restores them verbatim rather than re-serializing.
#[derive(Clone)]
struct PriorFreshInstall {
    kind: RuntimeKind,
    bytes: Vec<u8>,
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
        let (version, fresh_install) = self.write(
            by,
            "runtime install",
            Some(target.clone()),
            |(v, _): &(PolicyVersion, bool)| {
                format!("policy v{}, installer sha256 {sha256}", v.version)
            },
            |lock| {
                // Checked again under the lock: the policy may have changed.
                let plan = self.plan_install(name, runtime)?;
                if confirm == Confirm::Ask && !plan.also.is_empty() {
                    return Err(needs_confirmation(kind, name, &plan.also));
                }
                // The record first: one that cannot be written leaves the
                // policy as it was. An earlier attempt's matching record is
                // already on disk and left untouched. One this attempt writes
                // is rolled back if syncing its folder or saving the policy
                // fails, restoring any prior different-runtime record.
                let mut written_record = None;
                if plan.fresh_install && !plan.fresh_install_recorded {
                    written_record = Some(self.record_pending_fresh_install(
                        lock,
                        name,
                        kind,
                        plan.prior_fresh_install.as_ref(),
                        ops,
                    )?);
                }
                let saved =
                    self.save_policy_for_runtime(lock, by, name, &plan.overrides, Some(kind));
                let version = match saved {
                    Ok(version) => {
                        drop(written_record);
                        version
                    }
                    Err(error) => {
                        if let Some(record_file) = written_record {
                            return Err(self.rollback_pending_fresh_install(
                                name,
                                kind,
                                plan.prior_fresh_install.as_ref(),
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
                kept: None,
            };
            let why = format!("the installer {}", failed.ended());
            (failed.policy, failed.recorded) = self.undo_install(by, name, kind, &why)?;
            return Ok(Planned::Done(failed));
        }
        let mut kept = None;
        if fresh_install {
            let found = match runtime.fresh_defaults(&self.sandbox_home(name)) {
                Ok(found) => found,
                Err(why) => {
                    let msg = format!(
                        "cannot read {kind}'s settings ({why}) before initializing fresh defaults"
                    );
                    let (policy, _) = self.undo_install(by, name, kind, &msg)?;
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
                            let (policy, _) = self.undo_install(by, name, kind, &why)?;
                            return Err(Error::Session {
                                what: format!(
                                    "{why} while initializing fresh {kind} defaults in sandbox {name}: its output above says why. Nothing was recorded as installed, and policy v{policy} is without {kind}'s destinations. Fix the cause, then run `enclos runtime install {kind} --sandbox {name}` again"
                                ),
                            });
                        }
                        Err(e) => {
                            self.undo_install(by, name, kind, &e.to_string())?;
                            return Err(e);
                        }
                    }
                }
            }
        }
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
                let mut record = self.state.get(name)?.ok_or_else(|| Error::NoSuchSandbox {
                    name: name.to_string(),
                })?;
                record.runtime = Some(kind);
                self.state.put(lock, &record)?;
                // Recorded: a failure from here says so. The record is not
                // read again while a runtime is recorded.
                let cleared = self.clear_pending_fresh_install(name);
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
            self.read_pending_fresh_install(name, kind)?
        } else {
            None
        };
        let fresh_install_recorded = prior_fresh_install
            .as_ref()
            .is_some_and(|prior| prior.kind == kind);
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
            fresh_install,
            fresh_install_recorded,
            prior_fresh_install,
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

    /// Reads the fresh-install record, returning the runtime it names and its
    /// exact bytes if any. A record naming another runtime is preserved as
    /// that runtime's; one marked uncommitted after a failed rollback or
    /// otherwise not naming a runtime is refused rather than guessed at.
    fn read_pending_fresh_install(
        &self,
        name: &SandboxName,
        kind: RuntimeKind,
    ) -> Result<Option<PriorFreshInstall>> {
        let path = self.fresh_install_record(name);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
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
        if text == FRESH_INSTALL_UNCOMMITTED {
            return Err(Error::Session {
                what: format!(
                    "the fresh-install record {} was left uncommitted after a failed rollback, so enclos cannot tell whether {kind}'s files in the sandbox home predate enclos. Remove {} before installing again if no prior fresh install ran there (removing it makes the install treat existing files as pre-existing, and set no fresh-install default)",
                    path.display(),
                    path.display()
                ),
            });
        }
        match text.strip_suffix('\n').map(str::parse::<RuntimeKind>) {
            Some(Ok(recorded)) => Ok(Some(PriorFreshInstall {
                kind: recorded,
                bytes: text.into_bytes(),
            })),
            _ => Err(Error::Session {
                what: format!(
                    "the fresh-install record {} does not name a runtime, and enclos writes it only whole, so something else changed it. enclos cannot tell whether {kind}'s files in the sandbox home predate enclos. Look at it and put back what was there; removing it makes the install treat those files as pre-existing, and set no fresh-install default",
                    path.display()
                ),
            }),
        }
    }

    /// Writes the fresh-install record via a synced temporary file and rename,
    /// opening its folder before the rename and syncing the folder afterwards.
    /// If the post-rename directory sync fails, rolls back to `prior` (or
    /// disarms the newly published file if rollback fails). Returns the open
    /// writable handle so a subsequent policy-save failure can roll back and,
    /// if needed, disarm it too. Syncing reduces durability windows on normal
    /// filesystems but does not guarantee crash-proof durability if directory
    /// sync fails or power is lost mid-rollback.
    fn record_pending_fresh_install(
        &self,
        _lock: &StateLock,
        name: &SandboxName,
        kind: RuntimeKind,
        prior: Option<&PriorFreshInstall>,
        ops: &mut FreshInstallOps,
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
        writeln!(file, "{kind}")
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
            return Err(self.rollback_pending_fresh_install(
                name,
                kind,
                prior,
                file,
                failed(folder, e),
                ops,
            ));
        }
        Ok(file)
    }

    /// Undoes a newly published fresh-install record when directory sync or
    /// policy save fails before the installer runs: removes it when there was
    /// no prior record, or restores `prior`'s exact bytes when another
    /// runtime's record was there before. Reports cleanup or folder-sync
    /// failures truthfully via [`Error::CleanupFailed`], and if removing or
    /// restoring fails, overwrites the open file handle with
    /// [`FRESH_INSTALL_UNCOMMITTED`] so a retry cannot silently mistake the
    /// leftover record for genuine fresh-install provenance.
    fn rollback_pending_fresh_install(
        &self,
        name: &SandboxName,
        kind: RuntimeKind,
        prior: Option<&PriorFreshInstall>,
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
    /// once the runtime is recorded.
    fn clear_pending_fresh_install(&self, name: &SandboxName) -> Result<()> {
        let path = self.fresh_install_record(name);
        for file in [path.with_extension("new"), path] {
            match std::fs::remove_file(&file) {
                Ok(()) => {}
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
        Ok(())
    }
}

/// Written into an open fresh-install record handle when rollback fails after
/// publication, so a subsequent retry cannot silently mistake the leftover
/// record for genuine fresh-install provenance.
const FRESH_INSTALL_UNCOMMITTED: &str = "uncommitted\n";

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
}

#[cfg(test)]
pub(super) type SyncDirHook = Box<dyn FnMut(&File) -> std::io::Result<()>>;
#[cfg(test)]
pub(super) type RemoveFileHook = Box<dyn FnMut(&Path) -> std::io::Result<()>>;
#[cfg(test)]
pub(super) type RenameFileHook = Box<dyn FnMut(&Path, &Path) -> std::io::Result<()>>;
#[cfg(test)]
pub(super) type CheckPendingPolicyHook = Box<dyn FnMut(&SandboxName) -> Result<bool>>;

#[cfg(test)]
pub(super) struct FreshInstallOps {
    pub(super) sync_dir: SyncDirHook,
    pub(super) remove_file: RemoveFileHook,
    pub(super) rename_file: RenameFileHook,
    pub(super) check_pending_policy: Option<CheckPendingPolicyHook>,
}

#[cfg(test)]
impl FreshInstallOps {
    pub(super) fn real() -> Self {
        Self {
            sync_dir: Box::new(|dir| dir.sync_all()),
            remove_file: Box::new(|path| std::fs::remove_file(path)),
            rename_file: Box::new(|from, to| std::fs::rename(from, to)),
            check_pending_policy: None,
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
