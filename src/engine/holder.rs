//! A sandbox's namespace holder (ADR 0039), for a backend whose sessions
//! join one: one of the sandbox's services, which `sandbox start` installs
//! with the others, and the first session of a sandbox that was never
//! started installs alone. It stays until `sandbox stop`, and nothing enclos
//! does replaces one that answers: its network namespace holds the sandbox's
//! open sessions and services, and a new one would split them.

use std::fs::{File, OpenOptions, TryLockError};
use std::os::unix::fs::OpenOptionsExt;
use std::process::ExitStatus;
use std::time::{Duration, Instant};

use super::Engine;
use super::service::{PROXY_WAIT, Unit};
use crate::backend::{HeldNamespace, NamespaceHolder};
use crate::error::{Error, Result};
use crate::file_lock::LockedFile;
use crate::layout::LayoutError;
use crate::model::sandbox::{BackendKind, SandboxName, SandboxRecord};
use crate::service::ServiceLabel;

/// How often a wait for the namespace holder asks it again.
const HOLDER_POLL: Duration = Duration::from_millis(100);

/// How long a `sandbox stop` that cancelled a runtime update waits for it
/// to end before it says it could not confirm that: past the updater's
/// end, its output's wait ([`super::session::PUMP_DRAIN`]) and its step 9.
pub(super) const CANCEL_WAIT: Duration = Duration::from_secs(if cfg!(test) { 8 } else { 30 });

/// How often that wait looks again.
const CANCEL_POLL: Duration = Duration::from_millis(50);

/// How the mark that a runtime update runs names the pipe of its updater's
/// output: `output pipe:[<inode>]`, as `/proc` names it.
const OUTPUT_PIPE: &str = "output pipe:[";

impl Engine {
    /// The namespace holder of a sandbox on `backend`, when its sessions
    /// join one. Found among the backends this build has without asking
    /// whether it runs here, so a host where it does not still names the
    /// sandbox's services.
    pub(super) fn holder_of(&self, backend: BackendKind) -> Option<&dyn NamespaceHolder> {
        self.backends
            .iter()
            .find(|b| b.kind() == backend)?
            .namespace_holder()
    }

    /// What `record`'s namespace holder says of its namespace, when its
    /// sessions join one: an error when none answers.
    pub(super) fn held_namespace(
        &self,
        record: &SandboxRecord,
    ) -> Option<std::result::Result<HeldNamespace, String>> {
        let holder = self.holder_of(record.backend)?;
        Some(holder.ask(&self.sandbox_context(&record.name, record.proxy_port)))
    }

    /// The label of `record`'s namespace holder when one answers now, which
    /// `sandbox start` keeps as it runs.
    pub(super) fn answering_holder(&self, record: &SandboxRecord) -> Result<Option<ServiceLabel>> {
        match self.held_namespace(record) {
            Some(Ok(_)) => Ok(Some(self.label(&record.name, Unit::Holder)?)),
            Some(Err(_)) | None => Ok(None),
        }
    }

    /// Why the sandbox's namespace holder is to stay installed, asked in its
    /// turn just before a removal that may leave it would stop it: it
    /// answers, so a session may have joined its network namespace (ADR
    /// 0039), or whether it answers cannot be told. `None` when it may be
    /// removed.
    pub(super) fn holder_to_keep(&self, name: &SandboxName) -> Option<String> {
        match self.record(name) {
            Err(e) => Some(format!("whether it answers could not be told ({e})")),
            Ok(record) => match self.held_namespace(&record) {
                Some(Ok(_)) => Some(
                    "it answers, so a session may have joined its network namespace".to_owned(),
                ),
                Some(Err(_)) | None => None,
            },
        }
    }

    /// Makes sure `record`'s namespace holder answers before one of its
    /// sessions starts, when its sessions join one: installs its service
    /// when it is not installed, as when the sandbox was never started, and
    /// waits for it. One installed already is the service manager's to start
    /// again, so this only waits for it. A session that did not wait would
    /// fail to join.
    ///
    /// Whether one is installed is looked at, and one installed, in the
    /// sandbox's holder turn ([`Engine::holder_turn`]), which some callers
    /// take under the state lock and others outside it: `sandbox start` and
    /// a put-back of `runtime update` look and install one in that turn too,
    /// so no two of them both find none and install one each, the second
    /// replacing the first, which a session may have joined (ADR 0039). The
    /// wait for it to answer is outside the turn.
    ///
    /// That it answers is told only in the turn, where a removal that may
    /// stop it asks too ([`Engine::holder_to_keep`]) and then stops it: a
    /// holder that began to answer after that removal asked, and before the
    /// manager stopped it, is never found answering, so no session joins
    /// a namespace about to end. After the wait the turn is taken again to
    /// tell so; a holder stopped meanwhile is an error, not a join.
    pub(super) fn ensure_holder(&self, record: &SandboxRecord) -> Result<()> {
        let Some(holder) = self.holder_of(record.backend) else {
            return Ok(());
        };
        let name = &record.name;
        let ctx = self.sandbox_context(name, record.proxy_port);
        let turn = self.holder_turn(name, true)?;
        if holder.ask(&ctx).is_ok() {
            return Ok(());
        }
        if !self.unit_installed(name, Unit::Holder)? {
            crate::notes::say(&format!(
                "starting the namespace holder of sandbox {name}, whose network namespace its sessions join; it runs until `enclos sandbox stop {name}`"
            ));
            // Made by no one else yet when nothing of the sandbox ran before.
            self.create_logs_dir(name)?;
            self.services
                .start(&self.service_unit(record, Unit::Holder, &[])?)?;
        }
        drop(turn);
        self.holder_answers(name, holder, &ctx, PROXY_WAIT)?;
        let _turn = self.holder_turn(name, true)?;
        holder.ask(&ctx).map(|_| ()).map_err(|why| Error::Session {
            what: format!(
                "the namespace holder of sandbox {name}, whose network namespace its sessions join, stopped as it began to answer ({why}); start the session again"
            ),
        })
    }

    /// The sandbox's holder turn: held while a command looks whether the
    /// sandbox's namespace holder is installed and, finding none, installs
    /// one, so that two commands never both find none and install one each,
    /// the second replacing the first, whose network namespace a session may
    /// have joined meanwhile (ADR 0039). A file lock, released when the
    /// returned file is dropped or the process ends. Given `wait`, waits for
    /// another command that holds it; else `None` when one does. It is the
    /// innermost lock: nothing waits for the state lock while holding it.
    pub(super) fn holder_turn(&self, name: &SandboxName, wait: bool) -> Result<Option<LockedFile>> {
        self.file_turn(name, "holder", wait)
    }

    /// The sandbox's lifecycle turn: held by `sandbox start` and `sandbox
    /// stop` from before they look at the sandbox to the end of what they
    /// install or remove, and by `runtime update` from its last look before
    /// step 6 to the end of step 6, and again around step 9, so that what
    /// each decided from stays true while it removes services (ADR 0074).
    /// A session's start holds it too ([`Engine::session_turn`]). Waited
    /// for. Taken before the state lock and the holder turn, and never while
    /// either is held, so it is the outermost of the three. In it, an update
    /// takes its update turn and a start or a stop asks whether one is held
    /// ([`Engine::update_turn`]), without waiting.
    pub(super) fn lifecycle_turn(&self, name: &SandboxName) -> Result<LockedFile> {
        Ok(self
            .file_turn(name, "lifecycle", true)?
            .expect("a turn waited for is taken"))
    }

    /// The sandbox's lifecycle turn for a session's start (`exec`,
    /// `connect`, `dashboard`), held from before it takes the state lock
    /// until the session is recorded, and let go then: recording it records
    /// the sandbox running, and may install a namespace holder, so a
    /// `runtime update` that read the sandbox stopped, or a stop or a start
    /// that looked at it, would otherwise act on what no longer holds, and
    /// end the session it did not see. The session waits for them, and they
    /// for it, only while it starts, never while it runs. `None` when the
    /// sandbox is not recorded: its start fails on its own, with no lock
    /// made for it.
    pub(super) fn session_turn(&self, name: &SandboxName) -> Result<Option<LockedFile>> {
        match self.state.get(name)? {
            Some(_) => self.lifecycle_turn(name).map(Some),
            None => Ok(None),
        }
    }

    /// The sandbox's update turn: held by one `runtime update` from before
    /// it first looks at the sandbox to its end, so that no other update
    /// truncates its log, ends its sessions or runs an updater beside it
    /// (ADR 0074, proposed). A file lock, released when the returned file is
    /// dropped or the process ends; never waited for.
    ///
    /// Only taken in the sandbox's lifecycle turn ([`Engine::claim_update`],
    /// [`Engine::update_running`]), never waited for, and the update that
    /// holds it waits for the lifecycle turn again, and for the state lock,
    /// later: nothing that holds the lifecycle turn waits for it, so the
    /// order lifecycle → update → state → holder has no cycle.
    fn update_turn(&self, name: &SandboxName) -> Result<Option<LockedFile>> {
        self.file_turn(name, "update", false)
    }

    /// Whether a `runtime update` of the sandbox runs now: asked by a
    /// caller in the sandbox's lifecycle turn, where no update takes its
    /// update turn, so a turn held is an update's ([`Engine::claim_update`]).
    pub(super) fn update_running(&self, name: &SandboxName) -> Result<bool> {
        Ok(self.update_turn(name)?.is_none())
    }

    /// A mark of the sandbox's runtime update, `run/<name>.update.<which>`.
    fn update_mark(&self, name: &SandboxName, which: &str) -> std::path::PathBuf {
        self.layout.run_dir().join(format!("{name}.update.{which}"))
    }

    /// Whether `path` is there; one that cannot be looked at counts as
    /// there, so that a mark nobody can read never lets anything through.
    fn marked(path: &std::path::Path) -> bool {
        match std::fs::symlink_metadata(path) {
            Ok(_) => true,
            Err(e) => e.kind() != std::io::ErrorKind::NotFound,
        }
    }

    /// Writes `path`, made durable before this returns: its content, then
    /// its entry in the folder, which a crash or a power loss would
    /// otherwise lose with the file however its content was synced.
    fn write_mark(&self, path: &std::path::Path) -> Result<()> {
        self.write_mark_saying(path, "")
    }

    /// [`Engine::write_mark`], with `more` after its first line. Written
    /// aside, then renamed over `path`, so that a crash leaves the mark as
    /// it was or as it is now, never empty.
    fn write_mark_saying(&self, path: &std::path::Path, more: &str) -> Result<()> {
        self.publish_mark(path, more)?
    }

    /// [`Engine::write_mark_saying`], telling apart where it failed: the
    /// outer error is before the mark was renamed into place, so nobody can
    /// see it; the inner one is after, when the folder's entry could not be
    /// made durable, so a reader may see the mark already.
    fn publish_mark(&self, path: &std::path::Path, more: &str) -> Result<Result<()>> {
        use std::io::Write;
        let dir = self.layout.run_dir();
        let name = path
            .file_name()
            .map_or_else(|| "update".into(), |n| n.to_string_lossy().into_owned());
        let aside = dir.join(format!("{name}.new"));
        let io = |path: &std::path::Path| {
            let path = path.to_owned();
            move |source| crate::layout::LayoutError::Io { path, source }
        };
        std::fs::create_dir_all(&dir).map_err(io(&dir))?;
        let mut file = File::create(&aside).map_err(io(&aside))?;
        file.write_all(format!("enclos runtime update\n{more}").as_bytes())
            .map_err(io(&aside))?;
        file.sync_all().map_err(io(&aside))?;
        std::fs::rename(&aside, path).map_err(io(path))?;
        #[cfg(test)]
        if let Some(error) = test_hooks::take_mark_sync_error() {
            return Ok(Err(error));
        }
        Ok(File::open(&dir)
            .and_then(|folder| folder.sync_all())
            .map_err(io(&dir))
            .map_err(Error::from))
    }

    /// Writes in the mark that the sandbox's runtime update runs which pipe
    /// its next updater command writes its output to, made durable before
    /// that command starts: whatever becomes of the update, a process that
    /// still holds that pipe is one of its updater's, and a `sandbox stop`
    /// keeps the mark while one does ([`Engine::clear_unfinished_update`]).
    ///
    /// With it, when this process started, when that can be read: a process
    /// that started before it cannot have inherited that pipe, so one whose
    /// descriptors cannot be read is looked at further only when it started
    /// after ([`crate::lifecycle::proc::PipeHolders::unseen`]). Not read, every
    /// such process is.
    pub(super) fn mark_update_output(&self, name: &SandboxName, pipe: u64) -> Result<()> {
        let line = match crate::lifecycle::host::started_ticks() {
            Ok(ticks) => format!("{OUTPUT_PIPE}{pipe}] after {ticks}\n"),
            Err(_) => format!("{OUTPUT_PIPE}{pipe}]\n"),
        };
        self.write_mark_saying(&self.update_mark(name, "running"), &line)
    }

    /// Waits for the runtime update of the sandbox that a `sandbox stop`
    /// cancelled to end, for up to [`CANCEL_WAIT`], without the lifecycle
    /// turn, which the update takes again to end in (its step 9): the
    /// lifecycle turn once no update runs, or `None` when one still does.
    ///
    /// The wait bounds taking the turn too: it is asked for without
    /// waiting, at each look, so an update that holds it and does not end
    /// there (or any command that holds it as long) keeps no stop waiting
    /// past [`CANCEL_WAIT`]; and an end seen only after that is not taken
    /// for one seen within it.
    pub(super) fn await_cancelled_update(&self, name: &SandboxName) -> Result<Option<LockedFile>> {
        #[cfg(test)]
        if let Some(error) = test_hooks::take_wait_error() {
            return Err(error);
        }
        let begun = Instant::now();
        loop {
            if let Some(turn) = self.file_turn(name, "lifecycle", false)? {
                if !self.update_running(name)? {
                    return Ok((begun.elapsed() <= CANCEL_WAIT).then_some(turn));
                }
                drop(turn);
            }
            if begun.elapsed() >= CANCEL_WAIT {
                return Ok(None);
            }
            std::thread::sleep(CANCEL_POLL);
        }
    }

    /// Removes `path`, if there.
    fn clear_mark(path: &std::path::Path) -> Result<()> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(crate::layout::LayoutError::Io {
                path: path.to_owned(),
                source,
            }
            .into()),
        }
    }

    /// Takes the sandbox's update turn for one `runtime update`, in the
    /// lifecycle turn, waited for, and lets the lifecycle turn go: another
    /// update holding it refuses this one before anything is read or
    /// changed. A mark that an update which began earlier did not end
    /// ([`UpdateClaim`]) refuses it too: that update's process ended without
    /// its cleanup, and its updater may still run, until `sandbox stop`
    /// ends every session. Given `keep`, the turn is kept and the update
    /// marked as running, a `sandbox stop`'s cancellation of an earlier one
    /// cleared; else the turn is let go at once, for a dry run or a
    /// preflight, which only say what an update would meet.
    pub(super) fn claim_update(
        &self,
        name: &SandboxName,
        keep: bool,
    ) -> Result<Option<UpdateClaim>> {
        let lifecycle = self.lifecycle_turn(name)?;
        let Some(turn) = self.update_turn(name)? else {
            return Err(Error::Session {
                what: format!(
                    "a runtime update of sandbox {name} is already running, so this one did not start. No logical sandbox or update state was changed (local housekeeping may have occurred): no service was stopped, no session ended and its log was kept. Run `enclos runtime update {name}` again once it has ended."
                ),
            });
        };
        let running = self.update_mark(name, "running");
        if Self::marked(&running) {
            return Err(unfinished_update(name, "updated"));
        }
        if !keep {
            return Ok(None);
        }
        Self::clear_mark(&self.update_mark(name, "cancel"))?;
        // What an earlier update was left to put back is its own: this one
        // puts back only what is paused while it holds its claim.
        Self::clear_mark(&self.update_mark(name, "paused"))?;
        self.write_mark(&running)?;
        drop(lifecycle);
        Ok(Some(UpdateClaim {
            _turn: turn,
            running,
            keep: false,
            stopping: false,
        }))
    }

    /// Leaves to the runtime update that holds its claim now the runtime
    /// services an agent's command paused and could not install again
    /// beside it (`lines`, as [`super::pause::Paused`] writes them), added to
    /// what it was left before: an update that ends before its step 6
    /// installs them again ([`Engine::put_back_paused`]). Asked in the
    /// lifecycle turn.
    pub(super) fn leave_paused(&self, name: &SandboxName, lines: &str) -> Result<()> {
        let path = self.update_mark(name, "paused");
        let had = self.left_paused(name)?.unwrap_or_default();
        self.write_mark_saying(&path, &format!("{had}{lines}"))
    }

    /// What [`Engine::leave_paused`] left, after the mark's first line:
    /// `None` when nothing was.
    pub(super) fn left_paused(&self, name: &SandboxName) -> Result<Option<String>> {
        let path = self.update_mark(name, "paused");
        match std::fs::read_to_string(&path) {
            Ok(said) => Ok(Some(
                said.split_once('\n')
                    .map_or(String::new(), |(_, rest)| rest.to_owned()),
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(crate::layout::LayoutError::Io { path, source }.into()),
        }
    }

    /// Clears what [`Engine::leave_paused`] left, once it is put back or
    /// nothing is to be.
    pub(super) fn clear_left_paused(&self, name: &SandboxName) -> Result<()> {
        Self::clear_mark(&self.update_mark(name, "paused"))
    }

    /// Refuses `what` (`started`, …) of the sandbox while a runtime update
    /// of it runs, or one ended without its cleanup, before anything is
    /// changed (ADR 0074, proposed): the update ended its services and
    /// sessions, its updater runs through a session of its own, and a start
    /// meanwhile would end that session's proxy and leave the update's step
    /// 9 with services it did not stop. Asked in the lifecycle turn.
    pub(super) fn refuse_while_updating(&self, name: &SandboxName, what: &str) -> Result<()> {
        if self.update_running(name)? {
            return Err(Error::Session {
                what: format!(
                    "a runtime update of sandbox {name} is running, so it was not {what} and nothing was changed. Run the command again once the update has ended; `enclos sandbox stop {name}` cancels the update."
                ),
            });
        }
        if Self::marked(&self.update_mark(name, "running")) {
            return Err(unfinished_update(name, what));
        }
        Ok(())
    }

    /// Asks the runtime update of the sandbox that runs now to stop, for a
    /// `sandbox stop` in the lifecycle turn: the mark is made durable, then
    /// the state lock is taken once, so that an updater's session that
    /// began before the mark is recorded before the stop lists sessions,
    /// and one after it is never started ([`Engine::update_cancelled`]).
    /// The stop then ends the updater's session with every other.
    ///
    /// The outer error is the mark's, not in place: nothing was asked. The
    /// inner one is once the mark is in place, which the updater may see
    /// already: the folder's entry not made durable, or the barrier failed.
    /// The update was asked to stop, and the stop cannot tell that the
    /// request lasts or that no updater session escapes its listing.
    pub(super) fn cancel_update(&self, name: &SandboxName) -> Result<Result<()>> {
        if let Err(error) = self.publish_mark(&self.update_mark(name, "cancel"), "")? {
            return Ok(Err(error));
        }
        #[cfg(test)]
        if let Some(error) = test_hooks::take_barrier_error() {
            return Ok(Err(error));
        }
        Ok(self.state.lock().map(drop).map_err(Error::from))
    }

    /// Whether a `sandbox stop` cancelled the runtime update that runs now
    /// ([`Engine::cancel_update`]). A mark that cannot be read counts as a
    /// cancellation.
    pub(super) fn update_cancelled(&self, name: &SandboxName) -> bool {
        Self::marked(&self.update_mark(name, "cancel"))
    }

    /// Whether the mark of an update that did not end is there
    /// ([`UpdateClaim`]); one that cannot be looked at counts as there.
    pub(super) fn unfinished_update(&self, name: &SandboxName) -> bool {
        Self::marked(&self.update_mark(name, "running"))
    }

    /// For a `sandbox stop` that ended every recorded session while no
    /// update ran: clears the mark an update left when its process ended
    /// without its cleanup, or its updater was not seen to end
    /// ([`UpdateClaim::keep_mark`]), once nothing shows that updater may
    /// still run. Its process may have ended between starting the updater
    /// and recording its session, so no session names it: what does is the
    /// marker it started with, which every process it starts inherits (ADR
    /// 0030), named after it or never named. So the mark is cleared only
    /// when no process holds any marker of the sandbox, every recorded
    /// session being ended, and no process holds the pipe the mark names as
    /// its updater's output ([`Engine::mark_update_output`]), which what it
    /// started inherits too; else, or when either cannot be looked at, it
    /// stays, and why is returned. So too while a process of this user that
    /// started since the update did cannot be read, as one that is not
    /// dumpable cannot on Linux: it may hold that output unseen. A line
    /// naming that output that does not read keeps it too. A process that
    /// closed both its marker and that output is not seen, here as by every
    /// stop of a session, nor one of another user's: the mark cleared is not
    /// a proof that nothing of the updater runs.
    pub(super) fn clear_unfinished_update(
        &self,
        name: &SandboxName,
    ) -> Result<std::result::Result<(), String>> {
        if !self.unfinished_update(name) {
            return Ok(Ok(()));
        }
        let mark = self.update_mark(name, "running");
        let said = match std::fs::read_to_string(&mark) {
            Ok(said) => said,
            Err(e) => {
                return Ok(Err(format!(
                    "whether its updater still runs could not be told ({} cannot be read: {e})",
                    mark.display()
                )));
            }
        };
        let listed = |pids: &std::collections::BTreeSet<u32>| {
            pids.iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        // A line naming its output that does not read names a pipe all the
        // same: never taken for none.
        let mut pipes = Vec::new();
        for line in said.lines() {
            let Some(rest) = line.strip_prefix(OUTPUT_PIPE) else {
                continue;
            };
            match named_output(rest) {
                Some(pipe) => pipes.push(pipe),
                None => {
                    return Ok(Err(format!(
                        "which pipe its updater's output is cannot be read (`{line}` in {}), so whether a process still holds it could not be told; once nothing of that update runs, removing {} lets the next update and start run",
                        mark.display(),
                        mark.display()
                    )));
                }
            }
        }
        for (pipe, after) in pipes {
            #[cfg(test)]
            let held = match &self.pipe_look {
                Some(look) => look(pipe, after),
                None => crate::lifecycle::host::pipe_holders(pipe, after),
            };
            #[cfg(not(test))]
            let held = crate::lifecycle::host::pipe_holders(pipe, after);
            match held {
                Ok(held) if !held.seen.is_empty() => {
                    return Ok(Err(format!(
                        "processes still hold its updater's output, so its updater may still run (pid {})",
                        listed(&held.seen)
                    )));
                }
                // Not seen, which is not "not held": a process of this
                // user that began since the update's did, and cannot be
                // read, may hold it.
                Ok(held) if !held.unseen.is_empty() => {
                    return Ok(Err(format!(
                        "processes of this user that started since the update did cannot be looked at, as one that is not dumpable cannot (pid {}), so whether they hold its updater's output could not be told; once nothing of that update runs, removing {} lets the next update and start run",
                        listed(&held.unseen),
                        mark.display()
                    )));
                }
                Ok(_) => {}
                Err(e) => {
                    return Ok(Err(format!(
                        "whether a process still holds its updater's output could not be told ({e}); once nothing of that update runs, removing {} lets the next update and start run",
                        mark.display()
                    )));
                }
            }
        }
        let held = match crate::lifecycle::marker::every_holder(&self.markers(name)) {
            Err(e) => {
                return Ok(Err(format!(
                    "whether its updater still runs could not be told ({e})"
                )));
            }
            Ok(held) => held,
        };
        let pids: std::collections::BTreeSet<u32> = held.into_values().flatten().collect();
        if !pids.is_empty() {
            let listed: Vec<String> = pids.iter().map(u32::to_string).collect();
            return Ok(Err(format!(
                "processes no ended session accounts for still hold a marker of the sandbox, so its updater may still run (pid {})",
                listed.join(", ")
            )));
        }
        Self::clear_mark(&self.update_mark(name, "running"))?;
        Ok(Ok(()))
    }

    /// A file lock of the sandbox, `run/<name>.<which>.lock`, released when
    /// the returned file is dropped, which unlocks it ([`LockedFile`]), or
    /// the process ends. Given `wait`, waits for another command that holds
    /// it; else `None` when one does.
    fn file_turn(&self, name: &SandboxName, which: &str, wait: bool) -> Result<Option<LockedFile>> {
        use std::fs::{OpenOptions, TryLockError};
        let dir = self.layout.run_dir();
        let path = dir.join(format!("{name}.{which}.lock"));
        let io = |source| crate::layout::LayoutError::Io {
            path: path.clone(),
            source,
        };
        std::fs::create_dir_all(&dir).map_err(io)?;
        let file = LockedFile::new(
            OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&path)
                .map_err(io)?,
        );
        match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(TryLockError::WouldBlock) if wait => {
                file.lock().map_err(io)?;
                Ok(Some(file))
            }
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(io(e).into()),
        }
    }

    /// Waits up to `wait` for the namespace holder to answer, then says why
    /// it did not, as a session's start that cannot go on.
    fn holder_answers(
        &self,
        name: &SandboxName,
        holder: &dyn NamespaceHolder,
        ctx: &crate::backend::SandboxContext,
        wait: Duration,
    ) -> Result<()> {
        let begun = Instant::now();
        loop {
            let why = match holder.ask(ctx) {
                Ok(_) => return Ok(()),
                Err(why) => why,
            };
            if begun.elapsed() >= wait {
                return Err(Error::Session {
                    what: format!(
                        "the namespace holder of sandbox {name}, whose network namespace its sessions join, did not answer within {} s ({why}); `enclos logs {name}` shows its log",
                        wait.as_secs()
                    ),
                });
            }
            std::thread::sleep(HOLDER_POLL);
        }
    }

    /// `enclos holder run`: runs the sandbox's namespace holder to its end,
    /// as the service manager runs it (ADR 0039), with `stderr` as its
    /// stderr. How it ended, or why it could not start.
    pub fn run_holder(&self, name: &SandboxName, stderr: &File) -> Result<ExitStatus> {
        let record = self.record(name)?;
        let backend = self.backend_of(name)?;
        let holder = backend.namespace_holder().ok_or_else(|| Error::Holder {
            why: format!(
                "sandbox {name} is on {}, whose sessions join no namespace holder",
                record.backend
            ),
        })?;
        // The proxy's socket folder too, which the relay reaches.
        self.layout
            .create_proxy_socket_dir(name.as_str())
            .map_err(|source| crate::layout::LayoutError::Io {
                path: self.layout.sandbox_run_dir(name.as_str()),
                source,
            })?;
        let ctx = self.sandbox_context(name, record.proxy_port);
        // One namespace holder per sandbox (ADR 0039): the lock is taken
        // before its sockets are probed or bound and held until the holder
        // ends, where the connect probe in `bound_socket` alone cannot see
        // a holder bound but not yet listening — a second `holder run` in
        // that window would remove the first one's sockets, bind its own,
        // and split the sandbox's sessions between two network namespaces.
        let _lock = self.hold_holder_lock(name)?;
        holder
            .run(&ctx, stderr)
            .map_err(|e| Error::Holder { why: e.to_string() })
    }

    /// The lock only the sandbox's running namespace holder holds, taken by
    /// `holder run` before its sockets are probed or bound and held for the
    /// holder's whole life: it keeps a second `holder run` — started by hand
    /// or by the service manager while one lives — off the first one's
    /// sockets, as `hold_proxy_lock` in `super::net` does for a proxy that
    /// holds no port.
    pub(super) fn hold_holder_lock(&self, name: &SandboxName) -> Result<LockedFile> {
        let path = self.layout.holder_lock(name.as_str());
        let io = |source| LayoutError::Io {
            path: path.clone(),
            source,
        };
        self.layout
            .create_proxy_socket_dir(name.as_str())
            .map_err(io)?;
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(io)?;
        match file.try_lock() {
            Ok(()) => Ok(LockedFile::new(file)),
            Err(TryLockError::WouldBlock) => Err(Error::Holder {
                why: format!(
                    "a namespace holder already runs for sandbox {name}: a second one would split the sandbox's sessions between two network namespaces"
                ),
            }),
            Err(TryLockError::Error(e)) => Err(io(e).into()),
        }
    }
}

/// One `runtime update`'s hold on its sandbox ([`Engine::claim_update`]):
/// its update turn, and the mark that it runs, which is removed when this is
/// dropped, on every return and unwind. A process that ends without that,
/// killed or crashed, leaves the mark, and the next update, start or a
/// `sandbox stop` sees an update that did not end, whose updater may run on.
pub(super) struct UpdateClaim {
    _turn: LockedFile,
    running: std::path::PathBuf,
    /// Whether the mark stays when this is dropped ([`UpdateClaim::keep_mark`]).
    keep: bool,
    /// Whether the update began its step 6 ([`UpdateClaim::stops_services`]).
    stopping: bool,
}

impl UpdateClaim {
    /// Says the update begins its step 6, in the lifecycle turn: from here
    /// its step 9 or its put-back decides which services run again, not
    /// [`Engine::put_back_paused`].
    pub(super) fn stops_services(&mut self) {
        self.stopping = true;
    }

    /// Whether the update began its step 6.
    pub(super) fn stopping(&self) -> bool {
        self.stopping
    }

    /// Leaves the mark that the update runs in place when this is dropped,
    /// as if its process had ended without its cleanup: for an update whose
    /// updater was not seen to end, all it started included. The next
    /// update and start are refused until a `sandbox stop` finds nothing of
    /// it running ([`Engine::clear_unfinished_update`]).
    pub(super) fn keep_mark(&mut self) {
        self.keep = true;
    }
}

impl Drop for UpdateClaim {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        // One that cannot be removed refuses the next update and start
        // until `sandbox stop` removes it: never the reverse.
        let _ = std::fs::remove_file(&self.running);
    }
}

/// The pipe a line of the mark names as its updater's output, after
/// [`OUTPUT_PIPE`] (`<inode>]`, then ` after <ticks>` when the update's
/// process start was read), with that start: `None` when it does not read.
fn named_output(rest: &str) -> Option<(u64, Option<u64>)> {
    let (inode, tail) = rest.split_once(']')?;
    let inode = inode.parse().ok()?;
    match tail.trim() {
        "" => Some((inode, None)),
        tail => Some((inode, Some(tail.strip_prefix("after ")?.parse().ok()?))),
    }
}

/// The refusal of `what` while the mark of an update whose process ended
/// without its cleanup is there.
fn unfinished_update(name: &SandboxName, what: &str) -> Error {
    Error::Session {
        what: format!(
            "an earlier runtime update of sandbox {name} did not end (its process ended before it cleaned up, or its updater was not seen to end), and its updater may still run, so the sandbox was not {what}. No logical sandbox or update state was changed (local housekeeping may have occurred). Run `enclos sandbox stop {name}`, which ends every session of it and clears this once nothing of that update runs, then run the command again."
        ),
    }
}

/// Faults a test arms for the next cancellation of a runtime update by a
/// `sandbox stop` on this thread: its state-lock barrier, once the mark is
/// written ([`Engine::cancel_update`]), or its wait for the update to end
/// ([`Engine::await_cancelled_update`]).
#[cfg(test)]
pub(super) mod test_hooks {
    use std::cell::RefCell;

    use crate::error::Error;

    std::thread_local! {
        static NEXT_BARRIER_ERROR: RefCell<Option<Error>> = const { RefCell::new(None) };
        static NEXT_WAIT_ERROR: RefCell<Option<Error>> = const { RefCell::new(None) };
        static NEXT_MARK_SYNC_ERROR: RefCell<Option<Error>> = const { RefCell::new(None) };
    }

    /// The next mark renamed into place fails to make its folder's entry
    /// durable with `error`.
    pub(in crate::engine) fn fail_next_mark_sync_with(error: Error) {
        NEXT_MARK_SYNC_ERROR.with(|slot| *slot.borrow_mut() = Some(error));
    }

    pub(super) fn take_mark_sync_error() -> Option<Error> {
        NEXT_MARK_SYNC_ERROR.with(|slot| slot.borrow_mut().take())
    }

    pub(in crate::engine) fn fail_next_cancel_barrier_with(error: Error) {
        NEXT_BARRIER_ERROR.with(|slot| *slot.borrow_mut() = Some(error));
    }

    pub(in crate::engine) fn fail_next_cancel_wait_with(error: Error) {
        NEXT_WAIT_ERROR.with(|slot| *slot.borrow_mut() = Some(error));
    }

    pub(super) fn take_barrier_error() -> Option<Error> {
        NEXT_BARRIER_ERROR.with(|slot| slot.borrow_mut().take())
    }

    pub(super) fn take_wait_error() -> Option<Error> {
        NEXT_WAIT_ERROR.with(|slot| slot.borrow_mut().take())
    }
}
