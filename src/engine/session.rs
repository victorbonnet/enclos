//! Sessions started from the CLI: `enclos connect`, `enclos exec`, and the
//! installers and agent commands enclos runs in the user's terminal (design
//! §8, "Starting a session").

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{IsTerminal, PipeReader, Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Child, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};

use super::Engine;
use super::listener::ConnectStep;
use super::service::STOP_GRACE;
use super::start::{CommandKind, Group, Started, Starting};
use crate::backend::environment;
use crate::error::{Error, Result};
use crate::lifecycle::members::{Found, find};
use crate::lifecycle::process::{
    Signal, Signalled, group_of, processes, signal_group, signal_process,
};
use crate::lifecycle::stop::{GRACE, Stopped, describe_survivors, stop};
use crate::model::audit::Actor;
use crate::model::count;
use crate::model::plan::{Confirm, Plan, Planned};
use crate::model::sandbox::{SandboxName, SandboxState};
use crate::model::session::{Member, ProcessRef, SessionId, SessionRecord};
use crate::runtime::SandboxCommand;
use crate::state::{StateError, StateLock, StateStore, Wait};

/// How a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEnd {
    pub session: SessionId,
    /// The program's exit status, or, as a shell reports it, 128 plus the
    /// signal that ended it.
    pub exit: i32,
    /// The signal that ended the program, if one did.
    pub signal: Option<i32>,
    pub left: Left,
    /// Problems met while recording the session's members, and restarts
    /// asked, each said once.
    pub notes: Vec<String>,
    /// Asked to restart because its settings changed (ADR 0031).
    pub restarting: bool,
}

/// What the program left running when it exited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Left {
    /// Nothing: the session ended.
    Nothing,
    /// Members that still run. The session stays open, so `show` lists them
    /// and `rm` refuses, until `enclos sandbox stop` finds them gone.
    Running(Vec<Member>),
    /// enclos could not look, with why. The session stays open, as above.
    Unknown(String),
}

/// A session's program, waited for.
pub(super) struct Waited {
    pub status: ExitStatus,
    /// The members it left running, or why they could not be listed (its
    /// processes, or who holds its marker).
    pub left: Result<Vec<Found>>,
    /// The sure members last seen, recorded when `left` could not be listed.
    pub known: Vec<ProcessRef>,
    pub notes: Vec<String>,
}

/// How often a running session's processes are looked at, to record the
/// members it starts.
const WATCH: Duration = Duration::from_millis(500);
/// How often the wait for a session's program checks that it exited.
const EXIT_POLL: Duration = Duration::from_millis(20);
/// How long the session's end waits for other commands holding the state
/// lock, such as a `sandbox stop` ending other sessions one by one.
pub(super) const END_WAIT: Duration = Duration::from_secs(120);

impl Engine {
    /// Runs `command` (a shell by default) in the sandbox, in this
    /// terminal, and returns when it exits.
    pub fn connect(
        &self,
        by: &Actor,
        name: &SandboxName,
        command: Vec<OsString>,
        confirm: Confirm,
    ) -> Result<Planned<SessionEnd>> {
        let command = if command.is_empty() {
            environment::shell_command()
        } else {
            command
        };
        if confirm == Confirm::DryRun {
            return self.plan_connect(name, &command).map(Planned::DryRun);
        }
        self.run_in_sandbox(by, name, SandboxCommand::new(command), "connect")
            .map(Planned::Done)
    }

    /// Runs one command in the sandbox as an exec session, with this
    /// process's input and output, and returns when it exits: for a script
    /// or another program, as `connect` is for a person. An interactive
    /// session (`connect`, an installer, an agent command) holds back a
    /// runtime's settings restart (ADR 0031); an exec session does not.
    pub fn exec(
        &self,
        by: &Actor,
        name: &SandboxName,
        command: Vec<OsString>,
        confirm: Confirm,
    ) -> Result<Planned<SessionEnd>> {
        if command.is_empty() {
            return Err(Error::Session {
                what: "no command to run: give one after `--`, such as `enclos exec lab -- ls`"
                    .into(),
            });
        }
        if confirm == Confirm::DryRun {
            return self.plan_connect(name, &command).map(Planned::DryRun);
        }
        self.run_in_sandbox_as(
            by,
            name,
            SandboxCommand::new(command),
            "exec",
            CommandKind::Exec,
            None,
        )
        .map(|(end, _)| Planned::Done(end))
    }

    /// Runs `command` in the sandbox, in this terminal, as a recorded
    /// session (design §8 steps 1-6), and returns when it exits.
    pub(super) fn run_in_sandbox(
        &self,
        by: &Actor,
        name: &SandboxName,
        command: SandboxCommand,
        audit_name: &str,
    ) -> Result<SessionEnd> {
        self.run_in_sandbox_as(
            by,
            name,
            command,
            audit_name,
            CommandKind::Interactive,
            None,
        )
        .map(|(end, _)| end)
    }

    /// [`Engine::run_in_sandbox`] as an exec session, for a runtime's own
    /// command that reads something for enclos: it does not hold back a
    /// runtime's settings restart (ADR 0031), as `exec` does not.
    pub(super) fn run_exec_in_sandbox(
        &self,
        by: &Actor,
        name: &SandboxName,
        command: SandboxCommand,
        audit_name: &str,
    ) -> Result<SessionEnd> {
        self.run_in_sandbox_as(by, name, command, audit_name, CommandKind::Exec, None)
            .map(|(end, _)| end)
    }

    /// [`Engine::run_exec_in_sandbox`], told to end at `deadline` as
    /// [`Engine::run_in_sandbox_within`] is, for a runtime's own command
    /// that may not answer. Also says whether it was told to end.
    pub(super) fn run_exec_in_sandbox_within(
        &self,
        by: &Actor,
        name: &SandboxName,
        command: SandboxCommand,
        audit_name: &str,
        deadline: Instant,
    ) -> Result<(SessionEnd, bool)> {
        let kind = CommandKind::Exec;
        self.run_in_sandbox_as(by, name, command, audit_name, kind, Some(deadline))
    }

    /// [`Engine::run_exec_in_sandbox_within`] for a long-running process
    /// that does not handle signals itself, such as the app's bridge: a
    /// Ctrl-C, Ctrl-\\, hangup or TERM it receives while the command runs
    /// is passed on as usual, then, once the session's end is recorded,
    /// ends this process as that signal would have, rather than being
    /// taken by the wait.
    pub(super) fn run_exec_in_sandbox_then_signalled(
        &self,
        by: &Actor,
        name: &SandboxName,
        command: SandboxCommand,
        audit_name: &str,
        deadline: Instant,
    ) -> Result<(SessionEnd, bool)> {
        let kind = CommandKind::Exec;
        let at = Some(deadline);
        self.run_in_sandbox_signalled(by, name, command, audit_name, kind, at, true)
    }

    /// Runs `command` in the sandbox as a recorded session of `kind`, with
    /// this process's input and output (design §8 steps 1-6), and returns
    /// when it exits, ending it at `deadline`, and whether it did.
    fn run_in_sandbox_as(
        &self,
        by: &Actor,
        name: &SandboxName,
        command: SandboxCommand,
        audit_name: &str,
        kind: CommandKind,
        deadline: Option<Instant>,
    ) -> Result<(SessionEnd, bool)> {
        self.run_in_sandbox_signalled(by, name, command, audit_name, kind, deadline, false)
    }

    /// Runs a runtime install's own command in the sandbox, its installer,
    /// with `before_spawn` invoked under the state lock immediately before
    /// the backend's wrapper is spawned, and reports via `spawned` whether
    /// the wrapper was spawned (which does not say the command inside it
    /// ran). It starts under the policy as any launch does, guarded alike
    /// ([`Engine::revoke_abandoned_install_policy`]).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_in_sandbox_for_install(
        &self,
        by: &Actor,
        name: &SandboxName,
        command: SandboxCommand,
        audit_name: &str,
        deadline: Option<Instant>,
        before_spawn: impl FnOnce(
            &crate::state::StateLock,
            &crate::model::sandbox::SandboxRecord,
        ) -> Result<()>,
        spawned: &mut bool,
    ) -> Result<(SessionEnd, bool)> {
        self.run_in_sandbox_with_hook(
            by,
            name,
            command,
            audit_name,
            CommandKind::Interactive,
            deadline,
            false,
            before_spawn,
            spawned,
        )
    }

    /// [`Engine::run_in_sandbox_as`]; with `then_end`, a signal this
    /// process received while it waited then ends it
    /// ([`Engine::run_exec_in_sandbox_then_signalled`]).
    #[allow(clippy::too_many_arguments)]
    fn run_in_sandbox_signalled(
        &self,
        by: &Actor,
        name: &SandboxName,
        command: SandboxCommand,
        audit_name: &str,
        kind: CommandKind,
        deadline: Option<Instant>,
        then_end: bool,
    ) -> Result<(SessionEnd, bool)> {
        let mut spawned = false;
        self.run_in_sandbox_with_hook(
            by,
            name,
            command,
            audit_name,
            kind,
            deadline,
            then_end,
            |_, _| Ok(()),
            &mut spawned,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_in_sandbox_with_hook(
        &self,
        by: &Actor,
        name: &SandboxName,
        command: SandboxCommand,
        audit_name: &str,
        kind: CommandKind,
        deadline: Option<Instant>,
        then_end: bool,
        before_spawn: impl FnOnce(
            &crate::state::StateLock,
            &crate::model::sandbox::SandboxRecord,
        ) -> Result<()>,
        spawned: &mut bool,
    ) -> Result<(SessionEnd, bool)> {
        // First, so dropped last: after the session's end is recorded.
        let _held = HeldSession::new();
        let (command, reads) = command.into_parts();
        let summary = |started: &Started<KeepWaiting>| format!("session {}", started.session.id);
        let me = std::process::id();
        let leads_group = group_of(me)? == Some(me);
        let in_terminal = std::io::stdin().is_terminal()
            || std::io::stdout().is_terminal()
            || std::io::stderr().is_terminal();
        let group = Group::of(in_terminal, leads_group);
        self.wait_service_proxy(name)?;
        // Until the session is recorded, which records the sandbox running:
        // a lifecycle command that looked at the sandbox acts on what it read.
        let turn = self.session_turn(name)?;
        let Started {
            session,
            mut child,
            unreachable,
            prepared: keep_waiting,
        } = self.write(by, audit_name, Some(name.to_string()), summary, |lock| {
            // Never under a runtime's layer with no such runtime recorded,
            // which an interrupted install of an earlier enclos left.
            self.revoke_abandoned_install_policy(lock, by, name)?;
            let starting = Starting::Command {
                kind,
                group,
                reads: &reads,
            };
            let started = self.start_session_with_spawn_hook(
                lock,
                name,
                &command,
                starting,
                before_spawn,
                spawned,
                KeepWaiting::new,
            );
            self.failed_on_error(lock, name, audit_name, started)
        })?;
        drop(turn);

        // Past its deadline, it is told to end: each member, whatever its
        // process group, is stopped, not only the group it leads.
        let ended = AtomicBool::new(false);
        // In a group of its own, the program hears of a signal only when
        // this process passes it on, to the group it leads. In a terminal,
        // it hears the terminal's signals itself, but not a TERM sent to
        // this process alone, which is passed on to the program.
        let pgid = child.id();
        // Every signal received, for `then_end`.
        let mut heard = Vec::new();
        let mut pass_on = |notes: &mut Vec<String>| {
            if deadline.is_some_and(|at| Instant::now() >= at) {
                ended.store(true, Ordering::Relaxed);
            }
            for signal in keep_waiting.received() {
                if !heard.contains(&signal) {
                    heard.push(signal);
                }
                let sent = match (group, signal) {
                    (Group::Own, _) => signal_group(&session.root, pgid, signal),
                    (_, Signal::Term) => signal_process(&session.root, signal),
                    _ => continue,
                };
                let why = match sent {
                    Ok(Signalled::Sent | Signalled::Gone) => continue,
                    Ok(Signalled::NotLeader) => "the program no longer leads its group".to_owned(),
                    Ok(Signalled::Failed(why)) => why,
                    Err(e) => e.to_string(),
                };
                note(notes, format!("could not pass {} on: {why}", signal.name()));
            }
        };
        let waited =
            self.wait_session(&session, &mut child, deadline.map(|_| &ended), &mut pass_on);
        // Ends this process, as the first signal it heard would have, once
        // the session's end is recorded (or could not be), on every return.
        let _then_end = ThenEnd(match then_end {
            true => heard.first().copied(),
            false => None,
        });
        let timed_out = ended.load(Ordering::Relaxed);
        let why = timed_out.then_some("stopped at its time limit");
        let mut waited = match (waited, why) {
            (Ok(waited), _) => waited,
            // A member survived TERM and KILL: the session stays open.
            (Err(error), Some(why)) => {
                let error = Error::Session {
                    what: format!("{why}, but {error}"),
                };
                return Err(self.record_unended(by, "session end", &session, error));
            }
            (Err(error), None) => return Err(error),
        };
        if timed_out {
            // Nobody is there to end what it left running.
            self.stop_left(&session, &mut waited);
        }
        let exit = waited.status;
        let mut end = self
            .finish_session_saying(by, "session end", &session, waited, why)
            .map_err(|error| Error::WithContext {
                what: format!("{error} (the command itself ended: {exit})"),
                error: Box::new(error),
            })?;
        // Why the session could not reach its runtime's service (ADR 0028),
        // which explains a runtime's own "connection failed".
        end.notes.extend(unreachable);
        Ok((end, timed_out))
    }

    /// Runs `command` in the sandbox as an exec session for `enclos runtime
    /// update` (ADR 0074): its stdout and stderr stream to this process's
    /// stderr and its last [`UPDATE_LOG_LIMIT`] bytes are kept in `log`.
    /// The pump thread is joined before the session's end is recorded so the
    /// log is complete when any failure line names it.
    ///
    /// `None`, with nothing started, when a `sandbox stop` cancelled the
    /// update ([`Engine::cancel_update`]): that is looked at under the state
    /// lock the session is recorded under, so the stop either finds the
    /// session and ends it, or the session never starts.
    ///
    /// Once the program started and its session is recorded, this process
    /// keeps it whatever else fails: when the session's audit entry cannot
    /// be closed after that, the program is stopped (TERM then KILL, as at
    /// a time limit) and reaped, its end recorded, and the error says so,
    /// rather than leaving it running with no one waiting on it.
    ///
    /// What the program left running when it exited is stopped too (TERM
    /// then KILL): the update goes on only once nothing of its updater
    /// runs. When that is not seen — a member survived, what is left could
    /// not be looked at, the program could not be stopped or waited for, or
    /// a process still holds its output once the rest ended — this fails
    /// and says so in `log` ([`UpdateLog::unended`]), never waiting longer
    /// than [`PUMP_DRAIN`] for its output: the caller runs no other command
    /// and starts no service, and keeps the update's mark.
    pub(super) fn run_update_in_sandbox(
        &self,
        by: &Actor,
        name: &SandboxName,
        command: SandboxCommand,
        audit_name: &str,
        deadline: Option<Instant>,
        log: &mut UpdateLog,
    ) -> Result<Option<(SessionEnd, bool)>> {
        let (command, reads) = command.into_parts();
        let (reader, writer) = std::io::pipe().map_err(|e| Error::Session {
            what: format!("cannot open updater output pipe: {e}"),
        })?;
        // Which pipe it writes to, in the update's mark before it starts:
        // what still holds it once it ended is one of its own.
        let pipe = rustix::fs::fstat(&reader)
            .map_err(|e| Error::Session {
                what: format!("cannot identify the updater's output pipe: {e}"),
            })?
            .st_ino;
        self.mark_update_output(name, pipe)?;
        self.wait_service_proxy(name)?;
        let slot: std::cell::RefCell<Option<Started<KeepWaiting>>> = std::cell::RefCell::new(None);
        let summary = |_: &bool| match slot.borrow().as_ref() {
            Some(started) => format!("session {}", started.session.id),
            None => "not started: a `sandbox stop` cancelled the runtime update".to_owned(),
        };
        let under = log.policy;
        let spawned = std::cell::Cell::new(false);
        let opened = self.write(by, audit_name, Some(name.to_string()), summary, |lock| {
            if self.update_cancelled(name) {
                return Ok(false);
            }
            // The policy the update began under, and the person confirmed,
            // is the one each of its commands runs under: a change that
            // went in force since (it takes the state lock, not the
            // lifecycle turn) refuses the command, read under the same lock
            // its session would be recorded under.
            if let Some(under) = under {
                let (now, _) = self.active_policy(name)?;
                if now.version != under {
                    return Err(Error::Session {
                        what: format!(
                            "policy v{} of sandbox {name} went in force after its runtime update began under v{under}, so the {} did not start: it runs under the policy the update was asked under. Run `enclos runtime update {name}` again to update under v{}.",
                            now.version,
                            match audit_name {
                                "runtime version" => "version command",
                                _ => "updater",
                            },
                            now.version
                        ),
                    });
                }
            }
            let starting = Starting::Update {
                out: &writer,
                reads: &reads,
                spawned: &spawned,
            };
            // The updater failing is not the sandbox failing (F1): the sandbox
            // was running before the update and step 9 starts its services
            // again, so recording `Failed` here left it failed with none. This
            // session's audit entry still closes as failed — `write` closes it
            // with the error — and the update's own entry says why.
            let started = self.start_update_session(lock, name, &command, starting)?;
            *slot.borrow_mut() = Some(started);
            Ok(true)
        });
        // Its entry not closed, after the program started: this process owns
        // it all the same, and stops it below.
        let (started, unclosed) = match (opened, slot.into_inner()) {
            (Ok(false), _) => return Ok(None),
            (Ok(true), Some(started)) => (started, None),
            (Err(error), Some(started)) => (started, Some(error)),
            // Its program started and its session could not be recorded:
            // it was ended (KILL), and what it started with it only when it
            // ran in a scope whose end succeeded. Otherwise, or while its
            // output is still held, nothing shows that all it started ended.
            (Err(error), None) if spawned.get() => {
                drop(writer);
                let pump = log.spawn_pump(reader);
                let drained = log.finish_pump_within(pump, PUMP_DRAIN);
                let ended_whole =
                    self.scopes.is_some() && !matches!(error, Error::CleanupFailed { .. });
                if !(drained && ended_whole) {
                    let why = match drained {
                        false => format!(
                            "its program started, its session could not be recorded, and a process still held its output {} after it was ended",
                            spoken(PUMP_DRAIN)
                        ),
                        true => "its program started and its session could not be recorded: it was ended, but whether all it started ended too could not be told".to_owned(),
                    };
                    log.unended.get_or_insert(why);
                }
                return Err(error);
            }
            (Err(error), None) => return Err(error),
            (Ok(true), None) => unreachable!("a session that started is kept"),
        };
        let Started {
            session,
            mut child,
            unreachable,
            prepared: keep_waiting,
        } = started;
        // Drop the parent's write end so the pump sees EOF as soon as the
        // updater and anything it spawned exit.
        drop(writer);

        let pump = log.spawn_pump(reader);
        let ended = AtomicBool::new(unclosed.is_some());
        let pgid = child.id();
        let mut pass_on = |notes: &mut Vec<String>| {
            if deadline.is_some_and(|at| Instant::now() >= at) {
                ended.store(true, Ordering::Relaxed);
            }
            for signal in keep_waiting.received() {
                let sent = signal_group(&session.root, pgid, signal);
                let why = match sent {
                    Ok(Signalled::Sent | Signalled::Gone) => continue,
                    Ok(Signalled::NotLeader) => "the program no longer leads its group".to_owned(),
                    Ok(Signalled::Failed(why)) => why,
                    Err(e) => e.to_string(),
                };
                note(notes, format!("could not pass {} on: {why}", signal.name()));
            }
        };
        let watched = (deadline.is_some() || unclosed.is_some()).then_some(&ended);
        let waited = self.wait_session(&session, &mut child, watched, &mut pass_on);
        let timed_out = ended.load(Ordering::Relaxed);
        let why = match (&unclosed, timed_out) {
            (Some(_), _) => Some("stopped: the audit entry of its start could not be closed"),
            (None, true) => Some("stopped at its time limit"),
            (None, false) => None,
        };
        // What failed first, when the entry of its start could not be
        // closed: said whatever becomes of its end.
        let id = session.id;
        let with_first = |error: Error| match &unclosed {
            None => error,
            Some(first) => Error::WithContext {
                what: format!(
                    "the audit entry of the updater's session {id} could not be closed after it started ({first}), so the updater was stopped (TERM then KILL) rather than left running with no one waiting on it; then {error}"
                ),
                error: Box::new(error),
            },
        };
        // Not seen to end, all it started included: said in the log for the
        // caller, and never waited on for longer than `PUMP_DRAIN` more.
        let unended = |log: &mut UpdateLog, why: String| {
            log.unended.get_or_insert(format!("session {id}: {why}"));
        };
        let mut waited = match (waited, why) {
            (Ok(waited), _) => waited,
            (Err(error), Some(why)) => {
                log.finish_pump_within(pump, PUMP_DRAIN);
                unended(log, error.to_string());
                let error = Error::Session {
                    what: format!("{why}, but {error}"),
                };
                return Err(with_first(self.record_unended(
                    by,
                    "session end",
                    &session,
                    error,
                )));
            }
            (Err(error), None) => {
                log.finish_pump_within(pump, PUMP_DRAIN);
                unended(log, error.to_string());
                return Err(with_first(self.record_unended(
                    by,
                    "session end",
                    &session,
                    error,
                )));
            }
        };
        // Whatever it ended of: what it left running would run on beside
        // the services step 9 starts, or the next command.
        self.stop_left_with(&session, &mut waited, self.stop_members);
        let left = match &waited.left {
            Ok(left) if left.is_empty() => None,
            Ok(left) => Some(format!(
                "{} it started survived TERM and KILL",
                count(left.len(), "process", "processes")
            )),
            Err(e) => Some(format!("what it left running could not be looked at ({e})")),
        };
        // Once nothing of it is seen to run, its output ends at once; a
        // process that still holds it is one of its own that was not seen.
        let drained = log.finish_pump_within(pump, PUMP_DRAIN);
        let exit = waited.status;
        // Nothing of it seen, but its output held: its session is not ended,
        // as it would be for one with nothing left, nor its marker forgotten.
        // It stays open, the failed end in the audit log, and the update's
        // mark, which names that output, stays until a stop finds nothing
        // holding it.
        if left.is_none() && !drained {
            let held = format!(
                "a process still held its output {} after the rest of it ended",
                spoken(PUMP_DRAIN)
            );
            unended(log, held.clone());
            let error = Error::Session {
                what: format!(
                    "the updater's session {id} did not end: its program ended ({exit}), but {held}"
                ),
            };
            return Err(with_first(self.record_unended(
                by,
                "session end",
                &session,
                error,
            )));
        }
        if let Some(left) = &left {
            unended(log, left.clone());
        }
        let mut end = self
            .finish_session_saying(by, "session end", &session, waited, why)
            .map_err(|error| {
                with_first(Error::WithContext {
                    what: format!("{error} (the command itself ended: {exit})"),
                    error: Box::new(error),
                })
            })?;
        if let Some(left) = left {
            return Err(with_first(Error::Session {
                what: format!(
                    "the updater's session {id} did not end: its program ended ({exit}), but {left}, so it stays open and `enclos sandbox show {}` lists what still runs",
                    session.sandbox
                ),
            }));
        }
        if unclosed.is_some() {
            return Err(with_first(Error::Session {
                what: format!("its end was recorded (it ended: {exit})"),
            }));
        }
        end.notes.extend(unreachable);
        Ok(Some((end, timed_out)))
    }

    /// Starts the updater's process and records its session, under `lock`
    /// ([`Engine::start_session`]); a test stands in its own process for
    /// the backend's.
    fn start_update_session(
        &self,
        lock: &StateLock,
        name: &SandboxName,
        command: &[std::ffi::OsString],
        starting: Starting,
    ) -> Result<Started<KeepWaiting>> {
        #[cfg(test)]
        if let (Some(spawn), Starting::Update { out, spawned, .. }) = (&self.update_spawn, starting)
        {
            let keep_waiting = KeepWaiting::new()?;
            let started = spawn(self, lock, name, out, spawned)?;
            return Ok(Started {
                session: started.session,
                child: started.child,
                unreachable: started.unreachable,
                prepared: keep_waiting,
            });
        }
        self.start_session(lock, name, command, starting, KeepWaiting::new)
    }

    /// Saves `Failed { reason: "<what> failed: …" }` on the sandbox when
    /// `done`, the work of the audited command `what`, failed (design §8
    /// step 7): in the same write, whose audit entry then closes as failed.
    /// A sandbox recorded failed because services it ran are not all put
    /// back keeps that reason.
    /// The program the work started and could not record, it ended already;
    /// a proxy it started stays recorded and running, as after a `connect`
    /// that succeeds, for `sandbox stop` to end.
    pub(super) fn failed_on_error<T>(
        &self,
        lock: &StateLock,
        name: &SandboxName,
        what: &str,
        done: Result<T>,
    ) -> Result<T> {
        let error = match done {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        let marked = self.state.get(name).and_then(|record| match record {
            // No record, no state to mark: the sandbox does not exist.
            None => Ok(()),
            // Failed already, as services it ran are not all put back: that
            // stays what it says, so that the next update refuses the
            // sandbox until they are ([`awaits_repair`]).
            Some(record) if super::service::awaits_repair(&record.state) => Ok(()),
            Some(mut record) => {
                record.state = SandboxState::Failed {
                    reason: format!("{what} failed: {error}"),
                };
                self.state.put(lock, &record)
            }
        });
        Err(match marked {
            Ok(()) => error,
            Err(e) => Error::CleanupFailed {
                error: Box::new(error),
                left: format!("sandbox {name} not marked failed ({e})"),
            },
        })
    }

    /// Records how a session's program ended (design §8 step 6), as
    /// `audit_name`: the session ends, or stays open while it left members.
    pub(super) fn finish_session(
        &self,
        by: &Actor,
        audit_name: &str,
        session: &SessionRecord,
        waited: Waited,
    ) -> Result<SessionEnd> {
        self.finish_session_saying(by, audit_name, session, waited, None)
    }

    /// `finish_session`, with `why` it ended in its audit entry.
    pub(super) fn finish_session_saying(
        &self,
        by: &Actor,
        audit_name: &str,
        session: &SessionRecord,
        waited: Waited,
        why: Option<&str>,
    ) -> Result<SessionEnd> {
        let signal = waited.status.signal();
        let code = exit_code(waited.status);
        let exit = match why {
            Some(why) => format!("{code}, {why}"),
            None => code.to_string(),
        };
        let summary = |_: &()| match &waited.left {
            Ok(left) if left.is_empty() => format!("exit {exit}"),
            Ok(left) => format!(
                "exit {exit}, {} still running",
                count(left.len(), "process", "processes")
            ),
            Err(_) => format!("exit {exit}, could not look at what it left running"),
        };
        self.write_session_end(by, audit_name, session, summary, |lock| {
            self.end_or_track(lock, session, &waited)
        })?;
        let left = match waited.left {
            Ok(left) if left.is_empty() => Left::Nothing,
            Ok(left) => Left::Running(left.into_iter().map(|f| f.member).collect()),
            Err(e) => Left::Unknown(e.to_string()),
        };
        Ok(SessionEnd {
            session: session.id,
            exit: code,
            signal,
            left,
            notes: waited.notes,
            restarting: false,
        })
    }

    /// Records, as `audit_name`, a failed end for a session whose program
    /// `wait_session` did not see exit: one that survived TERM and KILL, or
    /// one enclos could not stop, as `error` says. The session stays open,
    /// so `sandbox show` lists it, and `sandbox stop` or the service's next
    /// `launch` tries again. Returns the entry's error, or `CleanupFailed`
    /// around `error` when the entry could not be written.
    pub(super) fn record_unended(
        &self,
        by: &Actor,
        audit_name: &str,
        session: &SessionRecord,
        error: Error,
    ) -> Error {
        let why = format!(
            "{error}; session {} stays open, and `enclos sandbox show {}` lists what still runs",
            session.id, session.sandbox
        );
        let opened = std::cell::Cell::new(false);
        let recorded = self.write_session_end(
            by,
            audit_name,
            session,
            // Never called: the work always fails.
            |_: &()| String::new(),
            |_| {
                opened.set(true);
                Err(Error::Session { what: why.clone() })
            },
        );
        match recorded {
            Err(unrecorded) if !opened.get() => Error::CleanupFailed {
                error: Box::new(error),
                left: format!("the session's end unrecorded ({unrecorded})"),
            },
            _ => Error::Session { what: why },
        }
    }

    /// `write` for a session's end, as `audit_name`. It waits even while
    /// another command holds the lock for long, such as a `sandbox stop`
    /// ending other sessions one by one, up to `END_WAIT`.
    fn write_session_end<T>(
        &self,
        by: &Actor,
        audit_name: &str,
        session: &SessionRecord,
        summary: impl Fn(&T) -> String,
        work: impl Fn(&StateLock) -> Result<T>,
    ) -> Result<T> {
        let waiting = Instant::now();
        loop {
            match self.write(
                by,
                audit_name,
                Some(format!("{} session {}", session.sandbox, session.id)),
                &summary,
                &work,
            ) {
                Err(Error::State(StateError::Locked { .. })) if waiting.elapsed() < END_WAIT => {}
                done => break done,
            }
        }
    }

    /// Waits for the session's program to exit, recording the members it
    /// starts as they appear (design §8), and returns its exit status and
    /// the members it left running. Once `ended` is set, it stops every
    /// member, TERM then KILL after `STOP_GRACE` each, as `sandbox stop`
    /// does with `GRACE`; a program that survives both is an error. Until
    /// then `look` runs at each look, before the program is reaped, so its
    /// pid cannot have been reused.
    pub(super) fn wait_session(
        &self,
        session: &SessionRecord,
        child: &mut Child,
        ended: Option<&AtomicBool>,
        look: &mut dyn FnMut(&mut Vec<String>),
    ) -> Result<Waited> {
        let lost = |e: std::io::Error| Error::Session {
            what: format!("lost the session's program: {e}"),
        };
        let mut known = session.tracked.clone();
        let mut saved = known.clone();
        let mut notes = Vec::new();
        let mut looked: Option<Instant> = None;
        let mut stopping = None;
        let status = loop {
            if let Some(status) = child.try_wait().map_err(lost)? {
                break status;
            }
            if stopping.is_none() && ended.is_some_and(|e| e.load(Ordering::Relaxed)) {
                // On another thread, so this one reaps the program as it
                // exits: a program not reaped would still be listed.
                let mut members = session.clone();
                members.tracked = known.clone();
                let stop_members = self.stop_members;
                let cgroups = self.cgroups().into_owned();
                stopping = Some(std::thread::spawn(move || {
                    stop_members(&cgroups, &members, STOP_GRACE)
                }));
            }
            if stopping
                .as_ref()
                .is_some_and(std::thread::JoinHandle::is_finished)
            {
                // Done signalling, and the program had not exited: it
                // survived TERM and KILL, or enclos could not stop it, so
                // waiting more would not end.
                let failed = match stopping.take().map(std::thread::JoinHandle::join) {
                    Some(Ok(Ok(Stopped::Clean | Stopped::Gone))) | None => None,
                    Some(Ok(Ok(Stopped::Survivors(left)))) => Some(format!(
                        "the program of session {} survived TERM and KILL ({})",
                        session.id,
                        describe_survivors(&left)
                    )),
                    Some(Ok(Err(e))) => Some(format!(
                        "could not stop the members of session {}: {e}",
                        session.id
                    )),
                    Some(Err(_)) => Some(format!(
                        "stopping the members of session {} failed",
                        session.id
                    )),
                };
                if let Some(what) = failed {
                    // Unless it exited since the last look.
                    if let Some(status) = child.try_wait().map_err(lost)? {
                        break status;
                    }
                    return Err(Error::Session { what });
                }
            }
            if looked.is_none_or(|at| at.elapsed() >= WATCH) {
                looked = Some(Instant::now());
                match processes() {
                    Ok(procs) => {
                        known = find(&procs, session, &known)
                            .iter()
                            .filter_map(Found::sure_ref)
                            .collect();
                    }
                    Err(e) => note(&mut notes, format!("could not look at its processes: {e}")),
                }
                // Recorded for `show`, `stop` and `rm`. This never waits for
                // the state lock: while another command holds it, a later
                // look records them, and the program's exit is still seen at
                // once. It waits for state.db's write lock as long as a write
                // no person waits on does (design §11), and sees the exit
                // that much later.
                if known != saved {
                    let tracked = self.state.try_lock().and_then(|lock| match lock {
                        Some(lock) => self
                            .members_state()
                            .track(&lock, session.id, &known)
                            .map(Some),
                        None => Ok(None),
                    });
                    match tracked {
                        Ok(Some(())) => saved = known.clone(),
                        Ok(None) => {}
                        Err(e) => note(&mut notes, format!("could not record its members: {e}")),
                    }
                }
                if stopping.is_none() {
                    look(&mut notes);
                }
            }
            std::thread::sleep(EXIT_POLL);
        };
        // The program exited while its members were being stopped: what
        // survived is listed below, as `left`.
        match stopping.map(std::thread::JoinHandle::join) {
            None | Some(Ok(Ok(_))) => {}
            Some(Ok(Err(e))) => note(&mut notes, format!("could not stop its members: {e}")),
            Some(Err(_)) => note(&mut notes, "stopping its members failed".to_owned()),
        }
        // The program's exit is not the session's end: what it left running
        // keeps the session open, so `show`, `stop` and `rm` still see it,
        // what holds its marker included (ADR 0030).
        // A look that fails cannot tell what is left, so the session stays
        // open.
        let left = (|| -> Result<Vec<Found>> {
            let look = self.look_now(&session.sandbox)?;
            let mut marked = session.clone();
            marked.tracked = known.clone();
            let marked = look.marked(&marked);
            known.clone_from(&marked.tracked);
            Ok(look.left(&marked)?)
        })();
        Ok(Waited {
            status,
            left,
            known,
            notes,
        })
    }

    /// Stops what the session's program left running, TERM then KILL, and
    /// looks again at what is left.
    pub(super) fn stop_left(&self, session: &SessionRecord, waited: &mut Waited) {
        self.stop_left_with(session, waited, stop);
    }

    /// [`Engine::stop_left`], stopping the members with `stop`: the
    /// engine's own ([`Engine::with_stop_members`]) for an updater, whose
    /// survivors a test stands in.
    fn stop_left_with(
        &self,
        session: &SessionRecord,
        waited: &mut Waited,
        stop: super::StopMembers,
    ) {
        let sure: Vec<ProcessRef> = match &waited.left {
            Ok(left) if !left.is_empty() => left.iter().filter_map(Found::sure_ref).collect(),
            _ => return,
        };
        let mut members = session.clone();
        members.tracked = waited.known.clone();
        members.tracked.extend(sure);
        // With what holds its marker, looked at again once stopped.
        if let Err(e) = self.stop_marked(&members, STOP_GRACE, stop) {
            note(
                &mut waited.notes,
                format!("could not stop what it left running: {e}"),
            );
        }
        // With what it was asked to stop: one that survived is still left,
        // whether or not it holds the marker or has a parent any more.
        waited.left = self
            .look_now(&session.sandbox)
            .and_then(|look| Ok(look.left(&members)?));
    }

    /// Ends the session, or, while it left members running or enclos could
    /// not look, records the members last seen.
    pub(super) fn end_or_track(
        &self,
        lock: &StateLock,
        session: &SessionRecord,
        waited: &Waited,
    ) -> Result<()> {
        let state = self.members_state();
        match &waited.left {
            Ok(left) if left.is_empty() => {
                state.end_session(lock, session.id)?;
                self.forget_marker(session);
            }
            Ok(left) => {
                let sure: Vec<ProcessRef> = left.iter().filter_map(Found::sure_ref).collect();
                state.track(lock, session.id, &sure)?;
            }
            Err(_) => state.track(lock, session.id, &waited.known)?,
        }
        Ok(())
    }

    /// The state store for a session's record of its members, as it runs
    /// and as its program ends: a write no person waits on, which would
    /// otherwise be lost (design §11).
    fn members_state(&self) -> Box<dyn StateStore> {
        self.state.waiting(Wait::Background)
    }

    /// Stops the sandbox's open sessions that `which` selects, so that
    /// something new can take their place, and ends each as it stops,
    /// adding it to `ended`. A member that survives refuses: its session
    /// stays open, and the error names each survivor, then `refused`, which
    /// says what was not done and what to do once they are ended.
    pub(super) fn stop_sessions(
        &self,
        lock: &StateLock,
        name: &SandboxName,
        which: impl Fn(&SessionRecord) -> bool,
        refused: &str,
        ended: &mut Vec<SessionId>,
    ) -> Result<()> {
        for session in self.state.sessions(name, true)?.into_iter().filter(&which) {
            let label = match &session.service {
                Some(service) => format!("the {service} service session {}", session.id),
                None => format!("the {} session {}", session.kind.as_str(), session.id),
            };
            let stopped = self
                .stop_marked(&session, GRACE, self.stop_members)
                .map_err(|e| Error::Session {
                    what: format!("could not stop {label} of sandbox {name}: {e}"),
                })?;
            match stopped {
                Stopped::Clean | Stopped::Gone => {
                    self.state.end_session(lock, session.id)?;
                    self.forget_marker(&session);
                    ended.push(session.id);
                }
                Stopped::Survivors(left) => {
                    return Err(Error::Session {
                        what: format!(
                            "{label} of sandbox {name} did not stop ({}), so {refused}",
                            describe_survivors(&left)
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    /// What `connect` would start, without starting anything.
    fn plan_connect(&self, name: &SandboxName, command: &[OsString]) -> Result<Plan> {
        let record = self.state.get(name)?.ok_or_else(|| Error::NoSuchSandbox {
            name: name.to_string(),
        })?;
        let (version, _) = self.active_policy(name)?;
        let mut changes = Vec::new();
        let mut starts_services = false;
        if let Some((listener, step)) = self.connect_step(&record)? {
            let service = listener.service.as_str();
            match step {
                ConnectStep::Nothing => {}
                ConnectStep::Unreadable(why) => changes.push(format!(
                    "leave the {service} of sandbox {name} as it is, since {why}"
                )),
                ConnectStep::Wait => changes.push(format!(
                    "wait for the {service} of sandbox {name} to listen"
                )),
                ConnectStep::Start => {
                    starts_services = true;
                    changes.push(format!(
                        "start the services of sandbox {name}, since its runtime's clients need its {service} (ADR 0028); they start again at each login until `enclos sandbox stop {name}`"
                    ));
                    if self.proxy_runs(name)? {
                        changes.push(format!(
                            "start the running proxy of sandbox {name} again as a service, which cuts the connections of its open sessions"
                        ));
                    }
                    changes.push(format!("wait for the {service} to listen"));
                }
            }
        }
        // With services installed, or about to be, the proxy is theirs to
        // start.
        if !starts_services && !self.has_services(name)? && !self.proxy_runs(name)? {
            changes.push(format!(
                "start the proxy of sandbox {name} on port {}",
                record.proxy_port
            ));
        }
        let holder = super::service::Unit::Holder;
        if !starts_services
            && self.holder_of(record.backend).is_some()
            && !self.unit_installed(name, holder)?
        {
            changes.push(format!(
                "start the namespace holder of sandbox {name}, whose network namespace its sessions join; it runs until `enclos sandbox stop {name}`"
            ));
        }
        let shown = command
            .iter()
            .map(|w| w.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        changes.push(format!(
            "run `{shown}` in sandbox {name} under policy v{}",
            version.version
        ));
        Ok(Plan {
            changes,
            ..Plan::default()
        })
    }
}

/// A program's exit status as a shell reports it: its code, or 128 plus
/// the signal that ended it.
pub(super) fn exit_code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

pub(super) fn note(notes: &mut Vec<String>, note: String) {
    if !notes.contains(&note) {
        notes.push(note);
    }
}

/// Keeps this process waiting for the program through Ctrl-C, Ctrl-\, a
/// hangup and TERM, as `system(3)` does for the first two. In a terminal
/// they reach this process along with the program, which may handle them
/// and go on; this process must outlive it to record the session's end.
/// The program itself was started before, with the default handling, and
/// keeps it. A program in a group of its own (no terminal: a script, CI)
/// gets nothing from a terminal, so those signals are passed on to its
/// group instead; a TERM sent to this process alone is passed on to the
/// program either way ([`KeepWaiting::received`]).
/// `limit` as a person reads it: in whole minutes, else in seconds.
pub(super) fn spoken(limit: Duration) -> String {
    match limit.as_secs() {
        0 => count(limit.as_millis() as usize, "millisecond", "milliseconds"),
        s if s % 60 == 0 => count((s / 60) as usize, "minute", "minutes"),
        s => count(s as usize, "second", "seconds"),
    }
}

/// How much of an updater's output `logs/update.log` keeps (A7, ADR 0074).
pub(super) const UPDATE_LOG_LIMIT: usize = 64 * 1024;

/// Host-side log of `enclos runtime update`: replaces `path` at the start
/// of the update, streams each chunk to this process's stderr, and keeps
/// the last [`UPDATE_LOG_LIMIT`] bytes in `path` across every command the
/// update runs.
pub(super) struct UpdateLog {
    path: PathBuf,
    tail: Vec<u8>,
    written: usize,
    /// The first of the update's sessions not seen to end, all it started
    /// included, and why ([`Engine::run_update_in_sandbox`]): its update
    /// runs no other command, starts no service and keeps its mark.
    pub(super) unended: Option<String>,
    /// The active policy version the update began under, which the person
    /// confirmed: each of its commands starts only while it is still the
    /// one in force ([`Engine::run_update_in_sandbox`]).
    pub(super) policy: Option<u32>,
}

/// How long the end of an updater's session waits for its output to end
/// once nothing of it is seen to run, or once it could not be stopped:
/// past that, a process holds it that was not seen, and the session is not
/// taken for ended.
pub(super) const PUMP_DRAIN: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 10 });

impl UpdateLog {
    /// Creates or truncates `path` for a new update run.
    pub(super) fn new(path: PathBuf) -> Result<UpdateLog> {
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder).map_err(|source| crate::layout::LayoutError::Io {
                path: folder.to_owned(),
                source,
            })?;
        }
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .map_err(|source| crate::layout::LayoutError::Io {
                path: path.clone(),
                source,
            })?;
        Ok(UpdateLog {
            path,
            tail: Vec::new(),
            written: 0,
            unended: None,
            policy: None,
        })
    }

    /// Spawns a thread that reads `reader` to EOF, mirrors each chunk to
    /// stderr, and keeps the rolling tail written to `self.path`.
    pub(super) fn spawn_pump(&mut self, mut reader: PipeReader) -> JoinHandle<(Vec<u8>, usize)> {
        let path = self.path.clone();
        let mut tail = std::mem::take(&mut self.tail);
        let mut written = self.written;
        std::thread::spawn(move || {
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .ok();
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = &buf[..n];
                        let _ = std::io::stderr().write_all(chunk);
                        let _ = std::io::stderr().flush();
                        written = written.saturating_add(n);
                        if written <= UPDATE_LOG_LIMIT
                            && let Some(f) = file.as_mut()
                        {
                            let _ = f.write_all(chunk);
                        }
                        if chunk.len() >= UPDATE_LOG_LIMIT {
                            tail.clear();
                            tail.extend_from_slice(&chunk[chunk.len() - UPDATE_LOG_LIMIT..]);
                        } else {
                            let excess =
                                (tail.len() + chunk.len()).saturating_sub(UPDATE_LOG_LIMIT);
                            if excess > 0 {
                                tail.drain(..excess);
                            }
                            tail.extend_from_slice(chunk);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            drop(file);
            if written > UPDATE_LOG_LIMIT {
                let _ = std::fs::write(&path, &tail);
            }
            (tail, written)
        })
    }

    /// Joins the pump thread so `self.path` is complete before the session's
    /// end is recorded, waiting up to `wait` for the output to end: whether
    /// it did. A process that still holds the output keeps the pump
    /// reading, and it is left to read on rather than waited for.
    pub(super) fn finish_pump_within(
        &mut self,
        pump: JoinHandle<(Vec<u8>, usize)>,
        wait: Duration,
    ) -> bool {
        let begun = Instant::now();
        while !pump.is_finished() {
            if begun.elapsed() >= wait {
                return false;
            }
            std::thread::sleep(EXIT_POLL);
        }
        if let Ok((tail, written)) = pump.join() {
            self.tail = tail;
            self.written = written;
        }
        true
    }
}

pub(super) struct KeepWaiting(Vec<(Signal, Arc<AtomicBool>, signal_hook::SigId)>);

/// How many sessions this process is starting, waits for or records the end
/// of ([`HeldSession`]).
static HELD: Mutex<usize> = Mutex::new(0);
/// The signals [`end_when_told`] ends this process on, each with whether it
/// came.
static TOLD: OnceLock<Vec<(i32, Arc<AtomicBool>)>> = OnceLock::new();
/// How long a session told to end by [`end_when_told`]'s signal may take.
const SESSION_END_WAIT: Duration = Duration::from_secs(8);

fn held() -> MutexGuard<'static, usize> {
    HELD.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keeps [`end_when_told`] from ending this process from before a session's
/// program is started until its end is recorded.
pub(super) struct HeldSession;

impl HeldSession {
    /// Never returns in a process that is ending: no program starts then.
    pub(super) fn new() -> HeldSession {
        *held() += 1;
        HeldSession
    }
}

impl Drop for HeldSession {
    fn drop(&mut self) {
        *held() -= 1;
    }
}

/// Makes this process end on TERM, and on Ctrl-C in a terminal, for as long
/// as it runs: the handlers of a session it waited for stay installed and do
/// nothing ([`KeepWaiting`]), so a program that goes on after one, as the
/// bridge does after reading usage, would ignore both. A session being
/// started or waited for hears the signal too, and gets a moment to end and
/// be recorded.
pub fn end_when_told() -> std::io::Result<()> {
    use std::io::IsTerminal as _;
    // Elsewhere INT may be ignored on purpose, as by a shell for a job it
    // runs in the background.
    let int = std::io::stdin().is_terminal().then_some(SIGINT);
    let numbers: Vec<i32> = [SIGTERM].into_iter().chain(int).collect();
    let mut told = Vec::new();
    for number in &numbers {
        let flag = Arc::new(AtomicBool::new(false));
        signal_hook::flag::register(*number, Arc::clone(&flag))?;
        told.push((*number, flag));
    }
    let _ = TOLD.set(told);
    let mut signals = signal_hook::iterator::Signals::new(numbers)?;
    std::thread::Builder::new()
        .name("signals".into())
        .spawn(move || {
            for number in signals.forever() {
                let since = Instant::now();
                loop {
                    let sessions = held();
                    if *sessions == 0 || since.elapsed() >= SESSION_END_WAIT {
                        // With the count locked, so that none starts now.
                        let _ = signal_hook::low_level::emulate_default_handler(number);
                        break;
                    }
                    drop(sessions);
                    std::thread::sleep(EXIT_POLL);
                }
            }
        })?;
    Ok(())
}

/// Ends this process when dropped, as the signal it holds would by
/// default ([`Engine::run_exec_in_sandbox_then_signalled`]).
struct ThenEnd(Option<Signal>);

impl Drop for ThenEnd {
    fn drop(&mut self) {
        let Some(signal) = self.0 else {
            return;
        };
        let number = match signal {
            Signal::Int => SIGINT,
            Signal::Quit => SIGQUIT,
            Signal::Hup => SIGHUP,
            Signal::Term => SIGTERM,
            _ => return,
        };
        eprintln!(
            "enclos: ending on {}, received while a session ran",
            signal.name()
        );
        // The handler `KeepWaiting` registered stays installed, doing
        // nothing: the default action is run instead.
        let _ = signal_hook::low_level::emulate_default_handler(number);
    }
}

impl KeepWaiting {
    pub(super) fn new() -> Result<Self> {
        let caught = [
            (SIGINT, Signal::Int),
            (SIGQUIT, Signal::Quit),
            (SIGHUP, Signal::Hup),
            (SIGTERM, Signal::Term),
        ];
        let mut handled = Vec::new();
        for (number, signal) in caught {
            let flag = Arc::new(AtomicBool::new(false));
            let id = signal_hook::flag::register(number, Arc::clone(&flag)).map_err(|e| {
                Error::Session {
                    what: format!("cannot keep waiting through signal {number}: {e}"),
                }
            })?;
            handled.push((signal, flag, id));
        }
        // One that came while the program was being started, before these
        // handlers: the session hears it all the same.
        for (number, _) in TOLD
            .get()
            .into_iter()
            .flatten()
            .filter(|(_, came)| came.load(Ordering::SeqCst))
        {
            for ((caught, _), (_, flag, _)) in caught.iter().zip(&handled) {
                if caught == number {
                    flag.store(true, Ordering::SeqCst);
                }
            }
        }
        Ok(KeepWaiting(handled))
    }

    /// The signals this process received since the last call.
    pub(super) fn received(&self) -> Vec<Signal> {
        self.0
            .iter()
            .filter(|(_, flag, _)| flag.swap(false, Ordering::Relaxed))
            .map(|(signal, ..)| *signal)
            .collect()
    }
}

impl Drop for KeepWaiting {
    fn drop(&mut self) {
        for (_, _, id) in self.0.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}
