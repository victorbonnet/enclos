//! The state store: sandbox records, behind one interface (ADR 0010).
//!
//! Every write takes a [`StateLock`], so writing outside the lock does not
//! compile.

pub mod sqlite;

use std::fs::File;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::model::Timestamp;
use crate::model::agent::{AgentName, AgentRecord};
use crate::model::audit::Actor;
use crate::model::net::{DeniedDestination, NetEvent};
use crate::model::pause::{HostPauseRecord, SandboxPauseRecord};
use crate::model::policy::{PendingPolicy, PolicySnapshot, PolicyVersion, SnapshotId};
use crate::model::runtime::{RuntimeKind, RuntimeVersion};
use crate::model::sandbox::{SandboxName, SandboxRecord};
use crate::model::secret::{SecretRecord, SecretRef, StoreName};
use crate::model::session::{ProcessRef, SessionId, SessionRecord};
use crate::model::unenforced::Acceptance;

/// Proof that this process holds the exclusive state lock. Released on drop.
///
/// Only a state store can create one, by taking the lock.
#[derive(Debug)]
pub struct StateLock {
    _file: Option<File>,
}

impl StateLock {
    /// Wraps a file on which this process holds an exclusive lock.
    fn held(file: File) -> Self {
        StateLock { _file: Some(file) }
    }

    /// A lock that guards nothing, for unit tests of other components.
    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        StateLock { _file: None }
    }
}

/// Lets go by unlocking, not only by closing. A child of this process that
/// was forked while the lock was held keeps a copy of the descriptor, and
/// `flock` holds the lock while any copy is open: closing alone would leave
/// the lock taken until that child runs its own program.
impl Drop for StateLock {
    fn drop(&mut self) {
        if let Some(file) = self._file.take() {
            let _ = file.unlock();
        }
    }
}

/// A change of the state database schema made by [`StateStore::migrate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Migration {
    /// The schema version before; 0 when the database was just created.
    pub from: u32,
    pub to: u32,
}

impl Migration {
    pub fn changed(self) -> bool {
        self.from != self.to
    }
}

pub type Result<T> = std::result::Result<T, StateError>;

/// How long a write to the state database waits for another's to finish
/// before it fails (design §11). A read never waits for a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// A write of a command the user waits on, who is told if it fails and
    /// can run it again; also the proxy's network log, since a connection
    /// waits for its row before it is forwarded.
    Command,
    /// A write no person waits on, which nobody would make again if it
    /// failed: a session's record of its members, and what `enclos launch`
    /// and `enclos proxy run` record.
    Background,
}

impl Wait {
    pub fn limit(self) -> Duration {
        match self {
            Wait::Command => Duration::from_secs(10),
            Wait::Background => Duration::from_secs(60),
        }
    }
}

/// A sandbox record that does not read: the name stored in it, which may
/// not be a sandbox's, and why.
#[derive(Debug)]
pub struct UnreadableRecord {
    pub name: String,
    pub error: StateError,
}

/// Sandbox records, each change made under the state lock, and the network
/// log beside them.
pub trait StateStore: NetLogStore {
    /// The same store, whose writes wait for another's as `wait` says.
    fn waiting(&self, wait: Wait) -> Box<dyn StateStore>;
    /// Takes the exclusive state lock, waiting a few seconds for another
    /// enclos command to finish.
    fn lock(&self) -> Result<StateLock>;
    /// Takes the state lock if no other command holds it, without waiting.
    fn try_lock(&self) -> Result<Option<StateLock>>;
    /// Creates the database if needed and applies pending schema migrations.
    fn migrate(&self, lock: &StateLock) -> Result<Migration>;
    fn get(&self, name: &SandboxName) -> Result<Option<SandboxRecord>>;
    fn list(&self) -> Result<Vec<SandboxRecord>>;
    /// Every sandbox record, as [`StateStore::list`], but one that does not
    /// read is its stored name and why, so that it does not hide the others.
    fn list_each(&self) -> Result<Vec<std::result::Result<SandboxRecord, UnreadableRecord>>>;
    fn put(&self, lock: &StateLock, rec: &SandboxRecord) -> Result<()>;
    fn remove(&self, lock: &StateLock, name: &SandboxName) -> Result<()>;
    /// Records a new sandbox with `snapshot` as its first, active policy
    /// version, in one transaction: a crash leaves both or neither. A name
    /// already recorded is an error.
    fn create_sandbox(
        &self,
        lock: &StateLock,
        rec: &SandboxRecord,
        snapshot: &PolicySnapshot,
        by: &Actor,
    ) -> Result<PolicyVersion>;

    /// Stores `snapshot` unless an identical one is stored, appends a policy
    /// version pointing to it, and makes that version the sandbox's active
    /// policy (ADR 0018). Any pending policy is dropped with it.
    fn save_policy(
        &self,
        lock: &StateLock,
        name: &SandboxName,
        snapshot: &PolicySnapshot,
        by: &Actor,
        restores: Option<u32>,
    ) -> Result<PolicyVersion>;
    /// The sandbox's active policy version and its snapshot.
    fn active_policy(&self, name: &SandboxName) -> Result<Option<(PolicyVersion, PolicySnapshot)>>;
    /// Version `number` of the sandbox's policy and its snapshot.
    fn policy_version(
        &self,
        name: &SandboxName,
        number: u32,
    ) -> Result<Option<(PolicyVersion, PolicySnapshot)>>;
    /// Makes `pending` the sandbox's pending policy, in place of any other;
    /// with `active`, that becomes a new active version first, in the same
    /// transaction (design §7). `restores` is the version a pending
    /// rollback restores, which the version applying it records.
    fn save_pending(
        &self,
        lock: &StateLock,
        name: &SandboxName,
        pending: &PolicySnapshot,
        active: Option<&PolicySnapshot>,
        by: &Actor,
        restores: Option<u32>,
    ) -> Result<(Option<PolicyVersion>, PendingPolicy)>;
    /// The sandbox's pending policy and its snapshot.
    fn pending_policy(&self, name: &SandboxName)
    -> Result<Option<(PendingPolicy, PolicySnapshot)>>;
    /// Drops the sandbox's pending policy; false when it had none.
    fn discard_pending(&self, lock: &StateLock, name: &SandboxName) -> Result<bool>;
    /// Makes the pending policy, if it is still `expected`, a new active
    /// version recorded as made by `by`; `None` when it is not.
    fn apply_pending(
        &self,
        lock: &StateLock,
        name: &SandboxName,
        expected: &SnapshotId,
        by: &Actor,
    ) -> Result<Option<PolicyVersion>>;
    /// Every policy version of the sandbox, oldest first.
    fn policy_history(&self, name: &SandboxName) -> Result<Vec<PolicyVersion>>;

    /// Records a session that started; its `id` is ignored and assigned.
    fn put_session(&self, lock: &StateLock, session: &SessionRecord) -> Result<SessionId>;
    /// Replaces the members recorded for a running session.
    fn track(&self, lock: &StateLock, id: SessionId, tracked: &[ProcessRef]) -> Result<()>;
    /// Records that a session ended.
    fn end_session(&self, lock: &StateLock, id: SessionId) -> Result<()>;
    /// Saves `rec` and records `session`, which started in that sandbox,
    /// in one transaction: a crash or a failed write never leaves one
    /// without the other. The session's `id` is ignored and assigned.
    fn start_session(
        &self,
        lock: &StateLock,
        session: &SessionRecord,
        rec: &SandboxRecord,
    ) -> Result<SessionId>;
    /// Saves `rec` and records that `ended`, sessions of that sandbox,
    /// ended, in one transaction.
    fn end_sessions(
        &self,
        lock: &StateLock,
        ended: &[SessionId],
        rec: &SandboxRecord,
    ) -> Result<()>;
    /// The sandbox's sessions, oldest first; only those not ended yet when
    /// `running_only`.
    fn sessions(&self, name: &SandboxName, running_only: bool) -> Result<Vec<SessionRecord>>;

    /// Records a new agent; a second with the same name is an error.
    fn insert_agent(
        &self,
        lock: &StateLock,
        sandbox: &SandboxName,
        agent: &AgentRecord,
    ) -> Result<()>;
    fn remove_agent(&self, lock: &StateLock, sandbox: &SandboxName, name: &AgentName)
    -> Result<()>;
    /// The sandbox's agents, by name.
    fn agents(&self, sandbox: &SandboxName) -> Result<Vec<AgentRecord>>;

    /// Records that `secret` was set now, in `store` when it is new: it
    /// stays in the store it first went to. True when it is new. Its value
    /// is the secret store's alone.
    fn put_secret(&self, lock: &StateLock, secret: &SecretRef, store: StoreName) -> Result<bool>;
    /// Forgets `secret`; false when it was not recorded.
    fn remove_secret(&self, lock: &StateLock, secret: &SecretRef) -> Result<bool>;
    /// The sandbox's secrets, by name.
    fn secrets(&self, sandbox: &SandboxName) -> Result<Vec<SecretRecord>>;

    /// Records that the sandbox runs with a field not enforced on this
    /// host, as the user accepted it (ADR 0038), in place of an earlier
    /// acceptance of that field.
    fn accept_unenforced(
        &self,
        lock: &StateLock,
        sandbox: &SandboxName,
        accepted: &Acceptance,
    ) -> Result<()>;
    /// The sandbox's acceptances, by field.
    fn acceptances(&self, sandbox: &SandboxName) -> Result<Vec<Acceptance>>;

    /// Records the version the sandbox's runtime reported (ADR 0074,
    /// proposed), in place of what it reported before.
    fn put_runtime_version(
        &self,
        lock: &StateLock,
        sandbox: &SandboxName,
        runtime: RuntimeKind,
        version: &RuntimeVersion,
        at: Timestamp,
    ) -> Result<()>;
    /// Forgets what the sandbox's runtime reported, once it may no longer
    /// be the version installed. Whether there was a version to forget.
    fn forget_runtime_version(&self, lock: &StateLock, sandbox: &SandboxName) -> Result<bool>;
    /// The version the sandbox's runtime last reported, and which runtime.
    fn runtime_version(
        &self,
        sandbox: &SandboxName,
    ) -> Result<Option<(RuntimeKind, RuntimeVersion)>>;

    /// The host pause record currently in force, if any.
    fn host_pause(&self) -> Result<Option<HostPauseRecord>>;
    /// Every `sandbox_pauses` row, ordered by sandbox name.
    fn sandbox_pauses(&self) -> Result<Vec<SandboxPauseRecord>>;
    /// One sandbox's `sandbox_pauses` row, if any.
    fn sandbox_pause(&self, sandbox: &SandboxName) -> Result<Option<SandboxPauseRecord>>;
    /// Creates or updates `host_pause` and upserts all `rows` into
    /// `sandbox_pauses` inside a single transaction, rolling back wholly on
    /// any failure.
    ///
    /// When a `host_pause` row already exists:
    /// - if `supersede` is `false`, `pause_all` is OR'd (never cleared back to
    ///   `false`) and the existing `by`/`at` are preserved while `revision`
    ///   advances monotonically;
    /// - if `supersede` is `true` (replacing a dead record that is no longer
    ///   in force), `pause_all`, `by` and `at` are overwritten with the new
    ///   pause's values while `revision` still advances monotonically.
    fn begin_pause(
        &self,
        lock: &StateLock,
        pause_all: bool,
        supersede: bool,
        by: &Actor,
        at: Timestamp,
        rows: &[SandboxPauseRecord],
    ) -> Result<HostPauseRecord>;
    /// Creates or updates the `host_pause` row in one transaction. When a row
    /// already exists, `pause_all` is OR'd (never cleared back to `false`) and
    /// `revision` advances monotonically.
    fn ensure_host_pause(
        &self,
        lock: &StateLock,
        pause_all: bool,
        by: &Actor,
        at: Timestamp,
    ) -> Result<HostPauseRecord>;
    /// Inserts or replaces a `sandbox_pauses` row and advances `host_pause.revision`
    /// in one transaction. Returns the new revision.
    fn put_sandbox_pause(
        &self,
        lock: &StateLock,
        rec: &SandboxPauseRecord,
        at: Timestamp,
    ) -> Result<u64>;
    /// Marks a `sandbox_pauses` row released (setting `released`, `by_user`,
    /// `by_host`) and advances `host_pause.revision` in one transaction.
    /// Returns the new revision.
    fn release_sandbox_pause(
        &self,
        lock: &StateLock,
        sandbox: &SandboxName,
        by: &Actor,
        at: Timestamp,
    ) -> Result<u64>;
    /// Deletes the `host_pause` row and every `sandbox_pauses` row in one transaction.
    fn clear_host_pause(&self, lock: &StateLock) -> Result<()>;
}

/// The network log (design §6). The proxy appends to it as connections
/// close, without the state lock: a log row changes no state.
pub trait NetLogStore {
    /// Records a connection; returns its row, for `finish`.
    fn record(&self, event: &NetEvent) -> Result<i64>;
    /// Record diagnostic provenance only for a host-registered run; otherwise record normally.
    fn record_probe(&self, event: &NetEvent, _tag: Option<&str>) -> Result<i64> {
        self.record(event)
    }
    fn begin_probe(&self, _sandbox: &SandboxName, _tag: &str) -> Result<()> {
        Ok(())
    }
    fn end_probe(&self, _tag: &str) -> Result<()> {
        Ok(())
    }
    /// Denials eligible for the approval inbox, excluding host-attributed diagnostics.
    fn denied_for_approval(&self, sandbox: &SandboxName) -> Result<Vec<DeniedDestination>> {
        self.denied(sandbox)
    }
    /// Sets a recorded connection's bytes, duration and reason, once it
    /// closed.
    fn finish(&self, row: i64, event: &NetEvent) -> Result<()>;
    /// The sandbox's connections, oldest first, from `since` on.
    fn events(&self, sandbox: &SandboxName, since: Option<Timestamp>) -> Result<Vec<NetEvent>>;
    /// Each destination the proxy denied for the sandbox, most recent first.
    fn denied(&self, sandbox: &SandboxName) -> Result<Vec<DeniedDestination>>;
    /// When the sandbox last tried a connection, allowed or refused. The
    /// default reads every event; `events` lists them oldest first.
    fn last_event(&self, sandbox: &SandboxName) -> Result<Option<Timestamp>> {
        Ok(self.events(sandbox, None)?.last().map(|e| e.at))
    }
}

/// Why the state store could not do what was asked.
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("enclos is not initialized: {path} is missing. Run `enclos init` first")]
    NotInitialized { path: PathBuf },
    #[error(
        "another enclos command is changing state and holds {path}. Try again when it finishes"
    )]
    Locked { path: PathBuf },
    #[error(
        "{path} uses schema {found}, older than this enclos ({current}). Stop and leave the installation as it is. Do not run `enclos init` or alter enclos's files; open an issue for help at https://github.com/victorbonnet/enclos/issues/new"
    )]
    OutdatedSchema {
        path: PathBuf,
        found: u32,
        current: u32,
    },
    #[error(
        "{path} uses schema {found}, written by a newer enclos (this one knows {current}). Upgrade enclos"
    )]
    NewerSchema {
        path: PathBuf,
        found: u32,
        current: u32,
    },
    #[error(
        "{path} was written by an unreleased build of enclos whose schema {found} differs from this one's, so it cannot be upgraded. Remove its sandboxes with that build (`enclos sandbox rm <name>`) or move the enclos folder aside, then run `enclos init` and create them again"
    )]
    UnknownSchema { path: PathBuf, found: u32 },
    #[error(
        "{path} holds a value enclos cannot read ({detail}). Restore state.db from a backup, and remove the state.db-wal and state.db-shm beside it, which belong to the damaged one"
    )]
    Corrupt { path: PathBuf, detail: String },
    #[error("cannot use {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("state database {path}: {source}")]
    Sqlite {
        path: PathBuf,
        source: rusqlite::Error,
    },
    /// One error for each of several writes made in one transaction.
    #[error(transparent)]
    Shared(Arc<StateError>),
}

impl StateError {
    /// Why a write failed, in words fit for a sandbox to read: no path of
    /// the host, and nothing SQLite says.
    pub fn why_not_written(&self) -> &'static str {
        use rusqlite::ErrorCode;
        match self {
            StateError::Shared(error) => error.why_not_written(),
            StateError::Sqlite { source, .. } => match source.sqlite_error_code() {
                Some(ErrorCode::DiskFull) => "the host's disk is full",
                Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => {
                    "enclos's database stayed busy"
                }
                Some(ErrorCode::ReadOnly) => "enclos's database cannot be written",
                _ => "writing to enclos's database failed",
            },
            StateError::Io { source, .. } if source.kind() == std::io::ErrorKind::StorageFull => {
                "the host's disk is full"
            }
            StateError::NewerSchema { .. } => {
                "enclos was upgraded and this proxy is still the earlier one"
            }
            _ => "writing to enclos's database failed",
        }
    }
}
