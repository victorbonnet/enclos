//! What an update of enclos (ADR 0093, proposed) asks of this install:
//! before a service is stopped, whether an open session whose recorded root
//! process is live is run by none of its running services and, as checks of
//! their own, whether a bridge runs in a terminal or a runtime update runs;
//! and whether its services serve, once they were started again. Other
//! processes are not looked for. Reads only.
//!
//! A service serves when it says so itself, not when its manager runs it:
//!
//! - the bridge, once the process of its unit says it is ready, in the file
//!   it holds locked: it opened its database and listens;
//! - a proxy, once the process of its unit recorded itself in `state.db`,
//!   which it does when it listens;
//! - a namespace holder, once it answers on its socket;
//! - a runtime's service, once `enclos launch`, the process of its unit,
//!   recorded the session of the program it started, and that still runs.
//!
//! What a runtime does after its program started is not looked at: enclos
//! has no question that every runtime answers.

use std::time::{Duration, Instant};

use super::Engine;
use super::service::Unit;
use crate::error::{Error, Result};
use crate::lifecycle::process::{is_same, processes};
use crate::model::audit::{Actor, Outcome};
use crate::model::sandbox::SandboxRecord;
use crate::model::session::{SessionId, SessionKind, SessionRecord};
use crate::service::{ServiceLabel, ServiceStatus};

const POLL: Duration = Duration::from_millis(200);

/// What showed that a service serves. Another process or session the next
/// time means that it ended in between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Serving {
    pid: u32,
    session: Option<SessionId>,
}

fn failed(what: impl Into<String>) -> Error {
    Error::Session { what: what.into() }
}

/// Whether `session` is of the kind, and the service, that `unit` records.
fn is_of(session: &SessionRecord, unit: Unit) -> bool {
    match unit {
        Unit::Proxy => session.kind == SessionKind::Proxy,
        Unit::Holder => false,
        Unit::Runtime(service) => {
            session.kind == SessionKind::Service
                && session.service.as_deref() == Some(service.as_str())
        }
    }
}

/// Whether `pid`, the process of a unit, runs the live `session` of that
/// unit: a proxy is that process, and a runtime's program is its child.
fn run_by(session: &SessionRecord, pid: u32) -> Result<bool> {
    let root = session.root.pid;
    Ok(match session.kind {
        SessionKind::Proxy => root == pid,
        SessionKind::Service => processes()?.iter().any(|p| p.pid == root && p.ppid == pid),
        SessionKind::Interactive | SessionKind::Exec => false,
    })
}

impl Engine {
    /// Refuses an update of enclos while something its services' stop would
    /// not end uses this install: a bridge in a terminal, an open session
    /// whose recorded root process is live and that no running service of
    /// the install runs, or a runtime update. Each keeps the old program
    /// running, which refuses the databases the new one migrated. Sessions
    /// and runtime updates are looked at only for the sandboxes recorded in
    /// an existing `state.db`.
    pub fn check_before_host_update(&self) -> Result<()> {
        if let Some(said) = self.bridge_in_terminal()? {
            return Err(failed(format!("{said}: stop it with Ctrl-C there first")));
        }
        for record in self.recorded()? {
            let name = &record.name;
            self.refuse_while_updating(name, "updated with enclos")?;
            for session in self.state.sessions(name, true)? {
                if is_same(&session.root)? && !self.run_by_a_service(&record, &session)? {
                    return Err(failed(format!(
                        "session {} of sandbox {name} ({}) still runs, and no service of this install runs it now: end it first (`enclos sandbox stop {name}` ends every one)",
                        session.id,
                        session.kind.as_str()
                    )));
                }
            }
        }
        Ok(())
    }

    /// Whether a unit the manager runs now runs `session`. The session's
    /// kind alone does not say so.
    fn run_by_a_service(&self, record: &SandboxRecord, session: &SessionRecord) -> Result<bool> {
        for unit in self.units(record) {
            if is_of(session, unit)
                && let ServiceStatus::Running { pid } =
                    self.services.status(&self.label(&record.name, unit)?)?
                && run_by(session, pid)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Waits up to `wait` until each of `labels` serves, then until all have
    /// for `steady` without a restart. An error says what was missing last.
    /// `state.db`, when there is one, is read even for no label: this
    /// program must be able to.
    pub fn services_serve(
        &self,
        labels: &[ServiceLabel],
        wait: Duration,
        steady: Duration,
    ) -> Result<()> {
        self.services_serve_with(labels, wait, steady, Instant::now, std::thread::sleep)
    }

    pub(super) fn services_serve_with(
        &self,
        labels: &[ServiceLabel],
        wait: Duration,
        steady: Duration,
        clock: impl Fn() -> Instant,
        sleep: impl Fn(Duration),
    ) -> Result<()> {
        let begun = clock();
        let mut since: Option<(Instant, Vec<Serving>)> = None;
        // What served last, kept over a look that found one that did not.
        let mut last: Option<Vec<Serving>> = None;
        let mut again = false;
        loop {
            let why = match self.all_serve(labels) {
                Ok(now) => {
                    let first = match since.take() {
                        Some((first, before)) if before == now => first,
                        _ => clock(),
                    };
                    if clock().duration_since(first) >= steady {
                        return Ok(());
                    }
                    again |= last.as_ref().is_some_and(|before| *before != now);
                    last = Some(now.clone());
                    since = Some((first, now));
                    match again {
                        true => "a service started again while they were watched".to_owned(),
                        false => format!(
                            "the services serve, but not yet for {} seconds without a break",
                            steady.as_secs_f32()
                        ),
                    }
                }
                Err(e) => {
                    since = None;
                    e.to_string()
                }
            };
            if clock().duration_since(begun) >= wait + steady {
                return Err(failed(why));
            }
            sleep(POLL);
        }
    }

    fn all_serve(&self, labels: &[ServiceLabel]) -> Result<Vec<Serving>> {
        let records = self.recorded()?;
        let bridge = self.bridge_label()?;
        labels
            .iter()
            .map(|label| {
                if *label == bridge {
                    let pid = self.ready_bridge()?;
                    return Ok(Serving { pid, session: None });
                }
                for record in &records {
                    for unit in self.units(record) {
                        if self.label(&record.name, unit)? == *label {
                            return self.serving(record, unit, label);
                        }
                    }
                }
                Err(failed(format!("{label} is not a service of this install")))
            })
            .collect()
    }

    fn serving(&self, record: &SandboxRecord, unit: Unit, label: &ServiceLabel) -> Result<Serving> {
        let ServiceStatus::Running { pid } = self.services.status(label)? else {
            return Err(failed(format!("{label} does not run")));
        };
        if unit == Unit::Holder {
            return match self.held_namespace(record) {
                Some(Ok(_)) => Ok(Serving { pid, session: None }),
                Some(Err(why)) => Err(failed(format!("{label} does not answer: {why}"))),
                None => Err(failed(format!("{label} is no namespace holder"))),
            };
        }
        // Each is looked at: more than one may be open.
        for session in self.state.sessions(&record.name, true)? {
            if is_of(&session, unit) && is_same(&session.root)? && run_by(&session, pid)? {
                return Ok(Serving {
                    pid,
                    session: Some(session.id),
                });
            }
        }
        Err(failed(format!(
            "{label} runs, and has not said that it serves"
        )))
    }

    /// The sandboxes on record; none where there is no `state.db`, which
    /// this does not make.
    fn recorded(&self) -> Result<Vec<SandboxRecord>> {
        match self.layout.state_db().exists() {
            true => Ok(self.state.list()?),
            false => Ok(Vec::new()),
        }
    }

    /// An audit entry of an update of enclos, closed at once: between its
    /// first and its last another program migrates the databases.
    pub fn note_host_update(
        &self,
        by: &Actor,
        command: &str,
        target: Option<String>,
        outcome: Outcome,
    ) -> Result<()> {
        self.note(by, command, target, outcome)
    }
}
