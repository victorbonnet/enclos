//! A policy change approved from the phone that waits for the runtime's
//! running work before the sandbox restarts into it (ADR 0097): the
//! sandbox's pending policy, with a mark beside `policy.toml` that says so,
//! which a bridge that starts again finds.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use enclos_protocol::approval::{Access, AccessKind};
use serde::{Deserialize, Serialize};

use super::Engine;
use super::idle::POLICY_WAIT;
use super::pending::{Change, Recorded};
use super::policy::ChangeOutcome;
use crate::error::Result;
use crate::layout::LayoutError;
use crate::model::audit::{Actor, Outcome};
use crate::model::plan::Confirm;
use crate::model::policy::{PendingPolicy, Policy, PolicySnapshot};
use crate::model::sandbox::SandboxName;
use crate::model::{Timestamp, now};
use crate::state::StateLock;

/// The mark, as kept in `policy.wait.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Mark {
    /// The pending policy that waits: by its snapshot, and by when it was
    /// saved once that is known, so that the same change pending again
    /// later is not taken for it.
    snapshot: String,
    #[serde(default)]
    saved: Option<Timestamp>,
    user: String,
    host: String,
    since: Timestamp,
    until: Timestamp,
    /// Set before anything stops: whether the sandbox had services, which
    /// a restart cut short starts again.
    #[serde(default)]
    restarting: Option<bool>,
}

impl Mark {
    fn names(&self, pending: &PendingPolicy) -> bool {
        self.snapshot == pending.snapshot.0 && self.saved.is_none_or(|at| at == pending.at)
    }

    fn by(&self) -> Actor {
        Actor {
            user: self.user.clone(),
            host: self.host.clone(),
        }
    }

    /// A clock set back does not make the wait longer.
    fn over(&self, now: Timestamp) -> bool {
        now >= self.until || now < self.since
    }
}

/// A policy change that waits for running work to end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingPolicy {
    /// When it applies whatever still runs.
    pub until: Timestamp,
}

/// Where an access the person approved stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessStands {
    InForce,
    Waits(WaitingPolicy),
    Neither,
}

/// What became of a waiting policy change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitEnd {
    Applied,
    /// Replaced, applied or discarded by someone else.
    Overtaken,
    Failed(String),
}

fn grants(policy: &Policy, access: &Access, scope: &str) -> bool {
    let has = |list: &[String], entry: &str| list.iter().any(|v| v == entry);
    match access.kind {
        AccessKind::Network => {
            let private = || {
                crate::net::host::AllowEntry::parse(scope)
                    .is_ok_and(|e| has(&policy.net.private, &e.host_text()))
            };
            has(&policy.net.allow, scope) && (!access.private || private())
        }
        AccessKind::Write => has(&policy.fs.write, scope),
        AccessKind::Read => false,
    }
}

impl Engine {
    fn wait_mark_file(&self, name: &SandboxName) -> PathBuf {
        self.layout
            .policy_file(name.as_str())
            .with_file_name("policy.wait.json")
    }

    fn read_wait_mark(&self, name: &SandboxName) -> Result<Option<Mark>> {
        let path = self.wait_mark_file(name);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(LayoutError::Io { path, source }.into()),
        };
        // One that does not read leaves an ordinary pending policy, which
        // the host applies or discards.
        Ok(serde_json::from_str(&text).ok())
    }

    /// In one step, as `policy.toml` is written.
    fn write_wait_mark(&self, name: &SandboxName, mark: &Mark) -> Result<()> {
        let path = self.wait_mark_file(name);
        let new = path.with_extension("json.new");
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&new)
            .and_then(|mut file| {
                file.write_all(&serde_json::to_vec(mark)?)?;
                file.sync_all()
            })
            .and_then(|()| std::fs::rename(&new, &path))
            .map_err(|source| LayoutError::Io { path, source }.into())
    }

    fn remove_wait_mark(&self, name: &SandboxName) -> Result<()> {
        let path = self.wait_mark_file(name);
        match std::fs::remove_file(&path) {
            Err(source) if source.kind() != std::io::ErrorKind::NotFound => {
                Err(LayoutError::Io { path, source }.into())
            }
            _ => Ok(()),
        }
    }

    /// The sandbox's pending policy when it waits for running work, rather
    /// than for `policy apply`.
    pub fn waiting_policy(&self, name: &SandboxName) -> Result<Option<WaitingPolicy>> {
        let Some(mark) = self.read_wait_mark(name)? else {
            return Ok(None);
        };
        Ok(self
            .state
            .pending_policy(name)?
            .filter(|(pending, _)| mark.names(pending))
            .map(|_| WaitingPolicy { until: mark.until }))
    }

    /// The sandboxes with a policy change that waits, or did.
    pub fn sandboxes_with_waiting_policy(&self) -> Result<Vec<SandboxName>> {
        Ok(self
            .state
            .list()?
            .into_iter()
            .map(|record| record.name)
            .filter(|name| self.wait_mark_file(name).exists())
            .collect())
    }

    /// Where `access` stands, whose entry in the policy is `scope`.
    pub fn access_stands(
        &self,
        name: &SandboxName,
        access: &Access,
        scope: &str,
    ) -> Result<AccessStands> {
        let view = self.policy(name)?;
        if grants(&view.snapshot.policy, access, scope) {
            return Ok(AccessStands::InForce);
        }
        Ok(match (view.waiting, &view.pending) {
            (Some(waiting), Some((_, pending))) if grants(&pending.policy, access, scope) => {
                AccessStands::Waits(waiting)
            }
            _ => AccessStands::Neither,
        })
    }

    /// Records a change the person approved on the phone, under the lock.
    /// `true` when it waits for running work, which only a change that
    /// takes no access away does: the caller restarts the sandbox into any
    /// other that needs it.
    pub(super) fn propose_from_phone(
        &self,
        lock: &StateLock,
        by: &Actor,
        name: &SandboxName,
        after: &str,
        snapshot: &PolicySnapshot,
    ) -> Result<(Recorded, bool)> {
        let was = match self.waiting_policy(name)? {
            Some(_) => self.read_wait_mark(name)?,
            None => None,
        };
        let (_, active) = self.active_policy(name)?;
        let hold = active.policy.widens_at_launch(&snapshot.policy)
            && (was.is_some() || !self.work_now(name).lets_restart());
        // Made while the sandbox is stopped for the change before: nothing
        // is left to wait for, and its services still have to start again.
        let stopped =
            was.as_ref().and_then(|w| w.restarting) == Some(true) && !self.has_services(name)?;
        // Before the policy is recorded as pending, so that a crash in
        // between never leaves one nobody applies.
        let mut mark = Mark {
            snapshot: snapshot.id.0.clone(),
            saved: None,
            user: by.user.clone(),
            host: by.host.clone(),
            since: was.as_ref().map_or_else(now, |w| w.since),
            until: was
                .as_ref()
                .map_or_else(|| now() + POLICY_WAIT, |w| w.until),
            restarting: stopped.then_some(true),
        };
        if hold {
            self.write_wait_mark(name, &mark)?;
        }
        let mut recorded = match self.propose(lock, by, name, Change::edit(after, snapshot)) {
            Ok(recorded) => recorded,
            Err(error) => {
                // The change was not made: what waited before still does.
                match &was {
                    Some(was) => self.write_wait_mark(name, was)?,
                    None => self.remove_wait_mark(name)?,
                }
                return Err(error);
            }
        };
        if let ChangeOutcome::Pending(_) = &recorded.applied.outcome {
            // Network rules that could not go in force at once wait too.
            let (_, active) = self.active_policy(name)?;
            if hold
                && active.policy.only_widens(&snapshot.policy)
                && let Some((pending, _)) = self.state.pending_policy(name)?
            {
                mark.saved = Some(pending.at);
                self.write_wait_mark(name, &mark)?;
                return Ok((recorded, true));
            }
            recorded.restarts |= was.is_some();
        }
        self.remove_wait_mark(name)?;
        Ok((recorded, false))
    }

    /// Restarts `name` into its waiting policy change once no work runs or
    /// its wait is over, and finishes a restart cut short. `None`: it still
    /// waits, or nothing does. For the bridge, which calls it again and
    /// again from one thread.
    pub fn apply_waiting_policy(&self, name: &SandboxName) -> Result<Option<WaitEnd>> {
        let Some(mut mark) = self.read_wait_mark(name)? else {
            return Ok(None);
        };
        let by = mark.by();
        let pending = self
            .state
            .pending_policy(name)?
            .map(|(pending, _)| pending)
            .filter(|pending| mark.names(pending));
        let Some(pending) = pending else {
            // In force already when a restart was cut short after that.
            let applied =
                mark.restarting.is_some() && self.active_policy(name)?.1.id.0 == mark.snapshot;
            let end = match applied {
                true => self
                    .start_what_stopped(&by, name, &mark)
                    .map_or_else(|e| WaitEnd::Failed(e.to_string()), |()| WaitEnd::Applied),
                false => WaitEnd::Overtaken,
            };
            // One a device writes just now stays.
            self.remove_mark_of(name, &mark)?;
            return Ok(Some(end));
        };
        if mark.restarting.is_none() {
            let work = self.work_now(name);
            let over = mark.over(now());
            if !work.lets_restart() && !over {
                return Ok(None);
            }
            // Says why it restarts now. A lock not free in time leaves the
            // change waiting: nothing stopped yet.
            let message = match work.lets_restart() {
                true => "no work runs any more: restarting into the waiting policy".to_owned(),
                false => format!(
                    "the wait is over: restarting into the waiting policy with {}",
                    work.recorded()
                ),
            };
            let lock = self.state.lock()?;
            // Changed from a device since it was read: looked at next time.
            if self.read_wait_mark(name)?.as_ref() != Some(&mark) {
                return Ok(None);
            }
            mark.restarting = Some(self.has_services(name)?);
            self.write_holding(
                lock,
                &by,
                "policy wait end",
                Some(name.to_string()),
                |_: &()| Outcome::ok(message),
                |_| self.write_wait_mark(name, &mark),
            )?;
        }
        let end = match self.restart_into(&by, name, &pending) {
            Ok(_) => self.start_what_stopped(&by, name, &mark),
            // Another change took its place while the sandbox stopped: only
            // what stopped is put back.
            Err(error) if self.read_wait_mark(name)?.as_ref() != Some(&mark) => {
                self.start_what_stopped(&by, name, &mark)?;
                Err(error)
            }
            Err(error) => Err(error),
        };
        self.remove_mark_of(name, &mark)?;
        Ok(Some(match end {
            Ok(()) => WaitEnd::Applied,
            Err(error) => WaitEnd::Failed(error.to_string()),
        }))
    }

    /// Removes `mark`, unless another change has put its own there.
    fn remove_mark_of(&self, name: &SandboxName, mark: &Mark) -> Result<()> {
        let _lock = self.state.lock()?;
        match self.read_wait_mark(name)?.as_ref() == Some(mark) {
            true => self.remove_wait_mark(name),
            false => Ok(()),
        }
    }

    fn start_what_stopped(&self, by: &Actor, name: &SandboxName, mark: &Mark) -> Result<()> {
        if mark.restarting == Some(true) && !self.has_services(name)? {
            self.start_sandbox(by, name)?;
        }
        Ok(())
    }

    /// Puts a change [`Engine::propose_from_phone`] recorded in force when
    /// it does not wait.
    pub(super) fn restart_unless_waiting(
        &self,
        by: &Actor,
        name: &SandboxName,
        (recorded, waits): (Recorded, bool),
    ) -> Result<super::PolicyApplied> {
        match waits {
            true => Ok(recorded.applied),
            false => self.restart_if_asked(by, name, Confirm::Yes, recorded),
        }
    }

    /// The policy a change from the phone starts from: the pending one when
    /// it waits for running work, else the active one. Refused while a
    /// change waits for the host.
    pub(super) fn phone_base(
        &self,
        view: &super::PolicyView,
    ) -> Option<(PolicySnapshot, Option<WaitingPolicy>)> {
        let Some((_, pending)) = &view.pending else {
            return Some((view.snapshot.clone(), None));
        };
        view.waiting
            .clone()
            .map(|waiting| (pending.clone(), Some(waiting)))
    }
}

/// What the person is told of a change that waits, on the phone.
pub fn waiting_reason(work: &super::Work, waiting: &WaitingPolicy) -> String {
    let until = waiting.until.strftime("%H:%M UTC");
    match work.lets_restart() {
        true => "Approved. The sandbox restarts now to apply it.".to_owned(),
        false => format!(
            "Approved, not in force yet. It waits for {}, then the sandbox restarts, at {until} at the latest.",
            work.told()
        ),
    }
}
