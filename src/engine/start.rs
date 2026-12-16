//! Starting a recorded session (design §8 steps 2-5): one way, for
//! `connect`, `exec`, the installers and agent commands, `enclos
//! dashboard` and `enclos launch`. What differs between them is [`Starting`] and what they do
//! once the program runs and before it is recorded.
//!
//! The order is load-bearing. On a host whose systemd is too old for a
//! scope nothing starts, so the check comes first. The program does not
//! start until the policy compiles and the secrets are read; the proxy a
//! command needs starts between the two, and stays if a later step fails.
//! The program starts holding a marker, which is named after it before the
//! session is recorded, so that a session started here has its marker. A
//! failure before the session is recorded kills the program, so that no
//! session stays open for a program that is ended; a kill that fails is
//! reported. In a scope (design §8) its cgroup is ended too, with what the
//! program started meanwhile; with none, only the program is killed.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use super::Engine;
use super::proxy::abandon;
use super::service::awaits_repair;
use crate::backend::{Launch, LaunchLimits};
use crate::error::{Error, Result};
use crate::layout::LayoutError;
use crate::lifecycle::cgroup::{Scope, Scopes, no_systemd_run};
use crate::lifecycle::process::{PsError, reference_of_child};
use crate::lifecycle::slice::SliceLimits;
use crate::model::limits::CpuShare;
use crate::model::now;
use crate::model::sandbox::{BackendKind, SandboxName, SandboxRecord, SandboxState};
use crate::model::session::{SessionId, SessionKind, SessionRecord};
use crate::state::StateLock;

/// How long what a failed start, or a probe, left in its cgroup has to die
/// of the kill.
pub(super) const SCOPE_END_WAIT: Duration = Duration::from_secs(5);

/// Which process group a session's program starts in (design §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Group {
    /// A group made for it, which it leads, and to which this process
    /// passes every signal it catches.
    Own,
    /// The group this process leads, as a terminal's job does: the program
    /// keeps the terminal, and this process is not a member.
    ThisProcess,
    /// The caller's group, which is not the session's: the session then has
    /// no group, only the processes the program starts.
    Caller,
}

impl Group {
    /// The group of a program this process starts. Without a terminal (a
    /// script, CI, a supervisor, whether or not this process leads its
    /// group), one made for it. In a terminal, when this process leads its
    /// group, as a terminal's job does, that group. Otherwise (a terminal,
    /// but not a job of its own, as in a shell's pipeline) the caller's. A
    /// terminal on any of the standard streams counts: with input piped in,
    /// the output still goes to the terminal, whose Ctrl-C must reach the
    /// program.
    pub(super) fn of(in_terminal: bool, leads_group: bool) -> Group {
        match (in_terminal, leads_group) {
            (false, _) => Group::Own,
            (true, true) => Group::ThisProcess,
            (true, false) => Group::Caller,
        }
    }

    /// The group a session records, with `program` the program's pid and
    /// `me` this process's.
    fn pgid(self, program: u32, me: u32) -> Option<u32> {
        match self {
            Group::Own => Some(program),
            Group::ThisProcess => Some(me),
            Group::Caller => None,
        }
    }
}

/// The kinds of session a command run from the CLI can be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CommandKind {
    Interactive,
    Exec,
}

impl From<CommandKind> for SessionKind {
    fn from(kind: CommandKind) -> SessionKind {
        match kind {
            CommandKind::Interactive => SessionKind::Interactive,
            CommandKind::Exec => SessionKind::Exec,
        }
    }
}

/// What a session is started for.
#[derive(Debug, Clone, Copy)]
pub(super) enum Starting<'a> {
    /// A command run from the CLI: it starts the sandbox's proxy if need be,
    /// reaches the runtime's service, and gets the sandbox's secrets as
    /// variables. It reads the files of the sandbox's `installers/` folder
    /// in `reads`, which enclos staged for it.
    Command {
        kind: CommandKind,
        group: Group,
        reads: &'a [PathBuf],
    },
    /// The runtime's dashboard, for `enclos dashboard` (ADR 0040): as an
    /// exec session, but in a group of its own and in no terminal, with no
    /// input and its output appended to `log`.
    Dashboard {
        log: &'a Path,
        listener: Option<&'a UnixListener>,
        reads: &'a [PathBuf],
    },
    /// The runtime's updater, for `enclos runtime update` (ADR 0074): as an
    /// exec session in a group of its own and in no terminal, with no input
    /// and its stdout and stderr sent to `out` for a host pump that streams
    /// to stderr and keeps the last 64 KiB in `logs/update.log`.
    /// `spawned` is set once its program started, before its session is
    /// recorded: a failure after that is one whose program, and what it
    /// started, may outlive the error.
    Update {
        out: &'a io::PipeWriter,
        reads: &'a [PathBuf],
        spawned: &'a std::cell::Cell<bool>,
    },
    /// A service of the sandbox's runtime, for the service manager. Its
    /// proxy already runs, and its secrets are as `service_secrets` says.
    Service { service: &'a str },
}

impl Starting<'_> {
    /// Whether the program may use this process's terminal, if it has one.
    /// A service never does, even under an `enclos launch` run by hand in
    /// one.
    fn in_terminal(self) -> bool {
        matches!(self, Starting::Command { .. })
    }

    /// The staged files the program reads.
    fn reads(self) -> Vec<PathBuf> {
        match self {
            Starting::Command { reads, .. }
            | Starting::Dashboard { reads, .. }
            | Starting::Update { reads, .. } => reads.to_vec(),
            Starting::Service { .. } => Vec::new(),
        }
    }

    fn group(self) -> Group {
        match self {
            Starting::Command { group, .. } => group,
            Starting::Dashboard { .. } | Starting::Update { .. } | Starting::Service { .. } => {
                Group::Own
            }
        }
    }

    /// Whether it starts as a command from the CLI does: the sandbox's
    /// proxy and namespace holder started if need be, its runtime's service
    /// reached, and its secrets as variables.
    fn starts_as_a_command(self) -> bool {
        matches!(
            self,
            Starting::Command { .. } | Starting::Dashboard { .. } | Starting::Update { .. }
        )
    }

    /// The session's kind, and its service if it is one.
    fn recorded_as(self) -> (SessionKind, Option<String>) {
        match self {
            Starting::Command { kind, .. } => (kind.into(), None),
            Starting::Dashboard { .. } | Starting::Update { .. } => (SessionKind::Exec, None),
            Starting::Service { service } => (SessionKind::Service, Some(service.to_owned())),
        }
    }

    /// What a program left running would be called.
    fn program(self) -> &'static str {
        match self {
            Starting::Command { .. } => "the program",
            Starting::Dashboard { .. } => "the dashboard",
            Starting::Update { .. } => "the updater",
            Starting::Service { .. } => "the service",
        }
    }
}

/// `command` with no input and its output appended to `log`.
fn output_to(command: &mut Command, log: &Path) -> io::Result<()> {
    if let Some(folder) = log.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let out = OpenOptions::new().create(true).append(true).open(log)?;
    let err = out.try_clone()?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    Ok(())
}

/// A session that started.
pub(super) struct Started<T> {
    pub session: SessionRecord,
    pub child: Child,
    /// Why the session cannot reach its runtime's service (ADR 0028).
    pub unreachable: Option<String>,
    /// What `before_recording` prepared.
    pub prepared: T,
}

/// Makes `tmp`, the folder `TMPDIR` names (the policy denies /tmp), a folder.
/// The sandbox owns its home and may have removed it, or left something else
/// in its place: that is replaced, never followed, so that what a sandbox
/// does to its own cache cannot keep its next session from starting.
fn fresh_tmp(tmp: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(tmp) {
        Ok(found) if found.is_dir() => return Ok(()),
        Ok(_) => std::fs::remove_file(tmp)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    match std::fs::create_dir(tmp) {
        // A process of the sandbox made one meanwhile.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        made => made,
    }
}

/// Ends `child`, whose session was not recorded, then what it left in its
/// scope through `end_scope`: the scope's cgroup holds what it started,
/// whatever its group and parent. The program goes first, so that nothing
/// joins the scope after, and it goes whether or not the scope can be ended;
/// what cannot be ended, or looked for, is reported with the failure.
fn end_unrecorded(
    child: Child,
    end_scope: impl FnOnce() -> std::result::Result<(), PsError>,
    error: Error,
    what: &str,
) -> Error {
    let error = abandon(child, error, what);
    match end_scope() {
        Ok(()) => error,
        Err(e) => Error::CleanupFailed {
            error: Box::new(error),
            left: format!("what {what} started ({e})"),
        },
    }
}

/// Why `named` did not start. In a scope, what ran is `systemd_run`: with none
/// there, that is the failure, not a program the user named.
fn failed_spawn(named: &str, systemd_run: Option<&Path>, e: &io::Error) -> String {
    match systemd_run {
        Some(path) if e.kind() == io::ErrorKind::NotFound && !path.exists() => no_systemd_run(path),
        _ => format!("could not start {named}: {e}"),
    }
}

impl Engine {
    /// `wrapped` as the program of a new scope in sandbox `name`'s slice,
    /// and that scope, when this engine runs programs in scopes (design §8).
    /// The slice is held to the limits of `limits` a slice holds first, so
    /// the program never runs outside them; with no scope, such a limit is
    /// refused. `Scopes::wrap` keeps only the program, its arguments,
    /// environment and folder, so anything else is set on what this
    /// returns.
    pub(super) fn in_scope(
        &self,
        name: &SandboxName,
        wrapped: Command,
        limits: &LaunchLimits,
    ) -> Result<(Command, Option<Scope>)> {
        let held = SliceLimits {
            memory: limits.memory(),
            cpu_percent: limits.cpu().map(CpuShare::percent),
        };
        let Some(scopes) = &self.scopes else {
            if !held.is_unset() {
                return Err(Error::Session {
                    what: "resources.memory and resources.cpu hold the sandbox's slice, and enclos runs no session in one here".into(),
                });
            }
            return Ok((wrapped, None));
        };
        let install = self.layout.install_id()?;
        scopes
            .limit_slice(&install, name.as_str(), &held)
            .map_err(|e| Error::Session {
                what: format!("cannot hold sandbox {name} to its limits: {e}"),
            })?;
        let (scoped, scope) = scopes.wrap(&install, name.as_str(), &wrapped);
        Ok((scoped, Some(scope)))
    }

    /// Starts `command` in the sandbox and records it as a session, under
    /// the state lock. `before_recording` runs once the program does, before
    /// the session is recorded, so that a failure there ends the program and
    /// leaves no session open. It runs no earlier because what it prepares
    /// may change how this process answers signals, as `KeepWaiting` does,
    /// which must not apply through the wait for the proxy and the secrets.
    pub(super) fn start_session<T>(
        &self,
        lock: &StateLock,
        name: &SandboxName,
        command: &[OsString],
        starting: Starting,
        before_recording: impl FnOnce() -> Result<T>,
    ) -> Result<Started<T>> {
        let mut spawned = false;
        self.start_session_with_spawn_hook(
            lock,
            name,
            command,
            starting,
            |_, _| Ok(()),
            &mut spawned,
            before_recording,
        )
    }

    /// [`Engine::start_session`], calling `before_spawn` under the state
    /// lock right before the backend's wrapper process is spawned; an error
    /// from it spawns nothing. `spawned` says whether the wrapper was
    /// spawned. A spawned wrapper says nothing of the program it wraps: it
    /// may fail or exit before that program runs.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_session_with_spawn_hook<T>(
        &self,
        lock: &StateLock,
        name: &SandboxName,
        command: &[OsString],
        starting: Starting,
        before_spawn: impl FnOnce(&StateLock, &SandboxRecord) -> Result<()>,
        spawned: &mut bool,
        before_recording: impl FnOnce() -> Result<T>,
    ) -> Result<Started<T>> {
        if let Some(what) = self.scopes.as_ref().and_then(Scopes::refusal) {
            return Err(Error::Session { what });
        }
        let mut record = self.record(name)?;
        self.check_interrupted_install(name, record.runtime)?;
        let mut compiled = self.compile_policy(name, record.proxy_port)?;
        // A service's `launch` waited for both before it took the lock.
        if starting.starts_as_a_command() {
            let ready = self.ensure_proxy_for_start(lock, &record)?;
            record = ready.record;
            if ready.port_changed {
                compiled = self.compile_policy(name, record.proxy_port)?;
            }
            self.ensure_holder(&record)?;
        }
        let (version, snapshot) = self.active_policy(name)?;
        let (program, args) = command.split_first().ok_or_else(|| Error::Session {
            what: "no command to run".into(),
        })?;
        let ctx = self.sandbox_context(name, record.proxy_port);
        // Before the secrets, which a service's start writes to files.
        let tmp = ctx.home.join("tmp");
        fresh_tmp(&tmp).map_err(|source| LayoutError::Io { path: tmp, source })?;
        let (service_port, unreachable, env, named) = match starting {
            Starting::Command { .. } | Starting::Dashboard { .. } | Starting::Update { .. } => {
                // The runtime's clients reach its service on the port it
                // holds now (ADR 0028), or the session says why it cannot.
                let (port, unreachable) = match self.service_port(&record) {
                    Ok(port) => (port, None),
                    Err(why) => (None, Some(why)),
                };
                // Read on the host, now: the sandbox reaches no secret store.
                let env = self.secret_env(&snapshot.policy)?;
                let named = format!("{} in {name}", program.to_string_lossy());
                (port, unreachable, env, named)
            }
            Starting::Service { service } => {
                let runtime = self.runtime_of(name)?;
                // Read on the host, as the service starts, never written to
                // the service manager's file (ADR 0022).
                let env = self.service_secrets(name, runtime, service, &snapshot.policy)?;
                let named = format!("the {runtime} {service} service");
                (None, None, env, named)
            }
        };
        let (limits, not_applied) = self.launch_limits_saying(&record, &snapshot.policy)?;
        let launch = Launch {
            program: program.clone(),
            args: args.to_vec(),
            env,
            in_terminal: starting.in_terminal(),
            service_port,
            dashboard_socket: matches!(
                starting,
                Starting::Dashboard {
                    listener: Some(_),
                    ..
                }
            ),
            limits,
            reads: starting.reads(),
        };
        let backend = self.backend_of(name)?;
        let wrapped = backend
            .wrap(&compiled, &ctx, &launch)
            .map_err(|e| Error::Session {
                what: format!("cannot start {named}: {e}"),
            })?;
        // What the policy says that this backend or this host does not
        // hold, before the program prints anything of its own.
        let host = not_applied
            .iter()
            .map(|n| n.gap.said_at_start(name.as_str()));
        for line in backend
            .said_at_start(&snapshot.policy, &ctx)
            .into_iter()
            .chain(host)
        {
            crate::notes::say(&line);
        }
        let (mut wrapped, mut scope) = self.in_scope(name, wrapped, &launch.limits)?;
        match starting {
            Starting::Dashboard { log, .. } => {
                output_to(&mut wrapped, log).map_err(|source| LayoutError::Io {
                    path: log.to_owned(),
                    source,
                })?;
            }
            Starting::Update { out, .. } => {
                let stdout = out.try_clone().map_err(|e| Error::Session {
                    what: format!("cannot pipe updater output: {e}"),
                })?;
                let stderr = out.try_clone().map_err(|e| Error::Session {
                    what: format!("cannot pipe updater output: {e}"),
                })?;
                wrapped
                    .stdin(Stdio::null())
                    .stdout(Stdio::from(stdout))
                    .stderr(Stdio::from(stderr));
            }
            _ => {}
        }
        let group = starting.group();
        if group == Group::Own {
            wrapped.process_group(0);
        }
        let marker = self.new_marker(name)?;
        let extra = match starting {
            Starting::Dashboard {
                listener: Some(listener),
                ..
            } if record.backend == BackendKind::Bubblewrap => {
                // Bubblewrap closes descriptors above stderr. Deliver the
                // inherited listener on stdin, which the adapter detaches.
                let fd = listener
                    .as_fd()
                    .try_clone_to_owned()
                    .map_err(|error| Error::Session {
                        what: format!("cannot pass the private dashboard listener: {error}"),
                    })?;
                wrapped.stdin(Stdio::from(fd));
                None
            }
            Starting::Dashboard {
                listener: Some(listener),
                ..
            } => Some((listener.as_fd(), "ENCLOS_DASHBOARD_FD")),
            _ => None,
        };
        // Establish any pre-spawn durable state (such as an install's
        // `started` record) right before spawning, so no sandboxed code can
        // change the home before that state is in place.
        before_spawn(lock, &record)?;
        let (child, marked) =
            marker
                .spawn_with(&mut wrapped, extra)
                .map_err(|e| Error::Session {
                    what: failed_spawn(&named, scope.as_ref().map(Scope::systemd_run), &e),
                })?;
        *spawned = true;
        if let Starting::Update {
            spawned: update_spawned,
            ..
        } = starting
        {
            update_spawned.set(true);
        }
        let mut marked = Some(marked);
        let recorded = (|| -> Result<(SessionRecord, T)> {
            let prepared = before_recording()?;
            // Read even if the program already exited: it is still a
            // session, with an exit status to report.
            let root = reference_of_child(&child)?;
            let unnamed = marked.take().expect("the marker is named once");
            match starting {
                // One that cannot be named stays where it is, never named,
                // and is not removed: what the updater started before it
                // was ended holds it, and the fence its update keeps is
                // cleared only once nothing does
                // ([`Engine::clear_unfinished_update`]).
                Starting::Update { .. } => {
                    unnamed
                        .name_or_keep(&root)
                        .map_err(|source| LayoutError::Io {
                            path: self.markers(name),
                            source,
                        })?;
                }
                _ => self.name_marker(name, unnamed, &root)?,
            }
            let cgroup = match &mut scope {
                Some(scope) => Some(scope.cgroup_of(child.id())?),
                None => None,
            };
            let (kind, service) = starting.recorded_as();
            let mut session = SessionRecord {
                id: SessionId(0),
                sandbox: name.clone(),
                kind,
                service,
                version: version.version,
                snapshot: snapshot.id,
                compiled: Some(compiled.display().to_string()),
                root,
                pgid: group.pgid(child.id(), std::process::id()),
                cgroup,
                tracked: Vec::new(),
                started_at: now(),
                ended_at: None,
            };
            if records_running(&starting, &record.state) {
                record.state = SandboxState::Running;
            }
            session.id = self.state.start_session(lock, &session, &record)?;
            Ok((session, prepared))
        })();
        match recorded {
            Ok((session, prepared)) => Ok(Started {
                session,
                child,
                unreachable,
                prepared,
            }),
            Err(e) => Err({
                // The updater's marker stays, never named: what its program
                // started before it was ended holds it, and the fence its
                // update keeps is cleared only once nothing does
                // ([`Engine::clear_unfinished_update`]).
                if let (Starting::Update { .. }, Some(unnamed)) = (starting, marked.take()) {
                    unnamed.keep();
                }
                match &scope {
                    Some(scope) => {
                        end_unrecorded(child, || scope.end(SCOPE_END_WAIT), e, starting.program())
                    }
                    None => abandon(child, e, starting.program()),
                }
            }),
        }
    }
}

/// Whether a session started as `starting` records its sandbox, now in
/// `state`, running. It does, also after a `launch` that failed and that
/// the service manager starts again, but not:
///
/// - for the updater's own session: a runtime update leaves the recorded
///   state as it was, so a sandbox the person had stopped stays stopped
///   (ADR 0074);
/// - over a failure a put-back after a failed step 6 of `runtime update`
///   recorded ([`awaits_repair`]): services the sandbox ran are not all
///   back, and a session that runs, or a service the put-back did install
///   starting, puts none of them back. Recorded running again, the sandbox
///   would be taken by the next update for one whose services are whole, and
///   its updater would run before they are put back. A whole `sandbox start`
///   or a `sandbox stop` replaces it.
fn records_running(starting: &Starting<'_>, state: &SandboxState) -> bool {
    !matches!(starting, Starting::Update { .. }) && !awaits_repair(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::cgroup::Hierarchy;
    use crate::lifecycle::marker::spawn_unmarked;

    const COMMAND: Starting = Starting::Command {
        kind: CommandKind::Exec,
        group: Group::Caller,
        reads: &[],
    };
    const SERVICE: Starting = Starting::Service { service: "gateway" };

    fn dashboard() -> Starting<'static> {
        Starting::Dashboard {
            log: Path::new("/data/enclos/sandboxes/lab/logs/dashboard.log"),
            listener: None,
            reads: &[],
        }
    }

    /// A stand-in for the hierarchy with a cgroup holding `text`, and a
    /// program for a failed start to end.
    fn started_in_cgroup(text: &str) -> (tempfile::TempDir, Hierarchy, Child) {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("s.scope");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("cgroup.procs"), text).unwrap();
        let cgroups = Hierarchy::at(dir.path());
        let child = spawn_unmarked(Command::new("/bin/sleep").arg("30")).unwrap();
        (dir, cgroups, child)
    }

    fn failed() -> Error {
        Error::Session {
            what: "the start failed".into(),
        }
    }

    #[test]
    fn a_failed_start_ends_the_program_and_its_cgroup() {
        let (dir, cgroups, child) = started_in_cgroup("");
        let pid = child.id();
        let cgroup = "/s.scope".parse().unwrap();
        let end = || cgroups.end(&cgroup, Duration::ZERO);
        let e = end_unrecorded(child, end, failed(), "the program");
        assert!(matches!(e, Error::Session { .. }), "{e}");
        assert_eq!(crate::lifecycle::process::reference(pid).unwrap(), None);
        let asked = std::fs::read_to_string(dir.path().join("s.scope/cgroup.kill"));
        assert_eq!(asked.unwrap(), "1");
    }

    #[test]
    fn a_failed_start_with_nothing_left_of_its_scope_is_only_that_failure() {
        let (_dir, _cgroups, child) = started_in_cgroup("");
        let e = end_unrecorded(child, || Ok(()), failed(), "the program");
        assert!(matches!(e, Error::Session { .. }), "{e}");
    }

    /// With the failure, and the program is ended all the same.
    #[test]
    fn a_failed_start_says_when_its_cgroup_could_not_be_told() {
        let (_dir, _cgroups, child) = started_in_cgroup("");
        let no_answer = || Err(PsError::Cgroup("no systemctl".into()));
        let e = end_unrecorded(child, no_answer, failed(), "the program");
        let Error::CleanupFailed { error, left } = e else {
            panic!("{e}");
        };
        assert!(matches!(*error, Error::Session { .. }));
        assert!(left.contains("what the program started"), "{left}");
    }

    #[test]
    fn a_missing_systemd_run_is_named_and_not_the_users_program() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("systemd-run");
        let not_found = io::Error::from(io::ErrorKind::NotFound);
        let what = failed_spawn("/bin/sh in lab", Some(&missing), &not_found);
        assert!(
            what.contains("user manager") && !what.contains("/bin/sh"),
            "{what}"
        );
        // Not in a scope, the program itself was not found.
        let what = failed_spawn("/bin/sh in lab", None, &not_found);
        assert!(what.contains("could not start /bin/sh in lab"), "{what}");
        // There, something else was: the folder the program starts in.
        std::fs::write(&missing, "").unwrap();
        let what = failed_spawn("/bin/sh in lab", Some(&missing), &not_found);
        assert!(what.contains("could not start /bin/sh in lab"), "{what}");
    }

    #[test]
    fn a_terminal_and_who_leads_the_group_choose_where_a_program_starts() {
        assert_eq!(Group::of(false, false), Group::Own);
        assert_eq!(Group::of(false, true), Group::Own);
        assert_eq!(Group::of(true, true), Group::ThisProcess);
        assert_eq!(Group::of(true, false), Group::Caller);
    }

    #[test]
    fn a_session_records_the_group_it_can_answer_for() {
        assert_eq!(Group::Own.pgid(7, 3), Some(7));
        assert_eq!(Group::ThisProcess.pgid(7, 3), Some(3));
        assert_eq!(Group::Caller.pgid(7, 3), None);
    }

    #[test]
    fn a_command_may_use_the_terminal_and_a_service_never_does() {
        assert!(COMMAND.in_terminal());
        assert!(!SERVICE.in_terminal());
        assert!(!dashboard().in_terminal());
    }

    #[test]
    fn a_service_leads_a_group_of_its_own_and_a_command_where_it_was_told() {
        assert_eq!(COMMAND.group(), Group::Caller);
        assert_eq!(SERVICE.group(), Group::Own);
        assert_eq!(dashboard().group(), Group::Own);
    }

    /// A dashboard starts as an exec does, recorded as one, and reads
    /// nothing staged.
    #[test]
    fn a_dashboard_starts_as_an_exec_does() {
        assert!(COMMAND.starts_as_a_command() && dashboard().starts_as_a_command());
        assert!(!SERVICE.starts_as_a_command());
        assert_eq!(dashboard().recorded_as(), (SessionKind::Exec, None));
        assert!(dashboard().reads().is_empty());
    }

    #[test]
    fn a_dashboards_output_goes_to_its_log_and_its_input_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("logs/dashboard.log");
        std::fs::create_dir_all(log.parent().unwrap()).unwrap();
        std::fs::write(&log, "kept\n").unwrap();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "read line; echo \"out $?\"; echo err >&2"]);
        output_to(&mut command, &log).unwrap();
        assert!(command.status().unwrap().success());
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "kept\nout 1\nerr\n");
    }

    #[test]
    fn a_session_is_recorded_as_what_it_was_started_for() {
        assert_eq!(COMMAND.recorded_as(), (SessionKind::Exec, None));
        let interactive = Starting::Command {
            kind: CommandKind::Interactive,
            group: Group::Own,
            reads: &[],
        };
        assert_eq!(interactive.recorded_as(), (SessionKind::Interactive, None));
        assert_eq!(
            SERVICE.recorded_as(),
            (SessionKind::Service, Some("gateway".to_owned()))
        );
    }

    /// Every session but the updater's records its sandbox running, over any
    /// state, a failure included, but over a failure a put-back after a
    /// failed step 6 recorded: services it ran are not all back, and no
    /// session puts them back, so the next update must still refuse it.
    #[test]
    fn a_session_records_the_sandbox_running_but_over_services_not_all_put_back() {
        let (_reader, out) = io::pipe().unwrap();
        let spawned = std::cell::Cell::new(false);
        let update = Starting::Update {
            out: &out,
            reads: &[],
            spawned: &spawned,
        };
        let repair = super::super::service::not_all_put_back("start failed: x");
        let other_failure = SandboxState::Failed {
            reason: "launch failed: the gateway exited".to_owned(),
        };
        for starting in [COMMAND, SERVICE, dashboard()] {
            for state in [
                SandboxState::Created,
                SandboxState::Stopped,
                SandboxState::Running,
                other_failure.clone(),
            ] {
                assert!(records_running(&starting, &state), "{state:?}");
            }
            assert!(!records_running(&starting, &repair), "{repair:?}");
        }
        for state in [SandboxState::Stopped, SandboxState::Running, repair] {
            assert!(!records_running(&update, &state), "{state:?}");
        }
    }

    #[test]
    fn a_tmp_folder_is_kept_with_what_it_holds() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        std::fs::write(tmp.join("kept"), "").unwrap();
        fresh_tmp(&tmp).unwrap();
        assert!(tmp.join("kept").exists());
    }

    #[test]
    fn a_missing_tmp_folder_is_made() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("tmp");
        fresh_tmp(&tmp).unwrap();
        assert!(tmp.is_dir());
    }

    /// Whatever a sandbox left there, a file, a link that leads nowhere or
    /// a link to a folder, becomes a folder of its own, and what a link
    /// led to is left alone.
    #[test]
    fn what_a_sandbox_left_in_place_of_tmp_is_replaced_and_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("tmp");
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("kept"), "").unwrap();

        std::fs::write(&tmp, "a file").unwrap();
        fresh_tmp(&tmp).unwrap();
        assert!(tmp.symlink_metadata().unwrap().is_dir());

        for target in [dir.path().join("nowhere"), elsewhere.clone()] {
            std::fs::remove_dir(&tmp).unwrap();
            std::os::unix::fs::symlink(&target, &tmp).unwrap();
            fresh_tmp(&tmp).unwrap();
            assert!(tmp.symlink_metadata().unwrap().is_dir());
        }
        assert!(elsewhere.join("kept").exists());
        assert!(!dir.path().join("nowhere").exists());
    }
}
