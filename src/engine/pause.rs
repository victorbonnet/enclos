//! A runtime's services stopped around one of the runtime's own commands
//! that a running service would get in the way of, then installed again:
//! Hermes's gateway serves every agent and holds its files, so its delete
//! of one runs while the gateway is stopped (design §10). It also serves
//! only the agents that existed when it started, so `agent add` restarts it
//! once the agent exists (design §9).

use super::Engine;
use super::service::{IfUnrecorded, Unit};
use crate::error::{Error, Result};
use crate::model::audit::Actor;
use crate::model::runtime::RuntimeKind;
use crate::model::sandbox::SandboxName;
use crate::runtime::adapter;
use crate::service::ServiceLabel;

/// The runtime services [`Engine::pause_runtime`] stopped, for
/// [`Engine::resume_runtime`] to install again.
#[must_use = "what was stopped is to be installed again"]
pub(super) struct Paused {
    units: Vec<Unit>,
    /// The sandbox's other services, which kept running: one of them gone
    /// by the resume means the sandbox was stopped meanwhile.
    others: Vec<ServiceLabel>,
}

impl Paused {
    /// The services stopped, by the names their runtime gives them.
    pub(super) fn names(&self) -> Vec<&'static str> {
        self.units.iter().map(|u| u.as_str()).collect()
    }

    /// What is left to a runtime update ([`Engine::leave_paused`]): a line
    /// `unit <name>` for each service stopped, `other <label>` for each kept.
    fn lines(&self) -> String {
        let units = self.units.iter().map(|u| format!("unit {}\n", u.as_str()));
        let others = self.others.iter().map(|l| format!("other {l}\n"));
        units.chain(others).collect()
    }

    /// What [`Paused::lines`] wrote, one or more times, the units named
    /// among `runtime`'s services: a line that does not read is an error,
    /// never taken for one that says nothing.
    fn read(text: &str, runtime: Option<RuntimeKind>) -> std::result::Result<Paused, String> {
        let services = runtime.map(|k| adapter(k).services()).unwrap_or_default();
        let mut paused = Paused {
            units: Vec::new(),
            others: Vec::new(),
        };
        for line in text.lines().filter(|l| !l.is_empty()) {
            if let Some(name) = line.strip_prefix("unit ") {
                let Some(service) = services.iter().find(|s| s.name.as_str() == name) else {
                    return Err(format!("`{line}` names no service of its runtime"));
                };
                let unit = Unit::Runtime(service.name);
                if !paused.units.contains(&unit) {
                    paused.units.push(unit);
                }
            } else if let Some(label) = line.strip_prefix("other ").and_then(ServiceLabel::parse) {
                if !paused.others.contains(&label) {
                    paused.others.push(label);
                }
            } else {
                return Err(format!("`{line}` does not read"));
            }
        }
        Ok(paused)
    }
}

/// What an install of paused services again says it did.
fn installed_again(labels: &Option<Vec<ServiceLabel>>) -> String {
    match labels {
        Some(labels) if labels.is_empty() => {
            "nothing to install again: installed already".to_owned()
        }
        Some(labels) => format!(
            "installed {} again",
            labels
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        None => "the sandbox was stopped meanwhile: nothing installed again".to_owned(),
    }
}

impl Engine {
    /// The sandbox's runtime services installed now, running or not: what
    /// [`Engine::pause_runtime`] would stop.
    pub(super) fn installed_runtime_services(
        &self,
        name: &SandboxName,
    ) -> Result<Vec<(Unit, ServiceLabel)>> {
        let record = self.record(name)?;
        let installed = self.installed_labels(name)?;
        let services = record
            .runtime
            .map(|kind| adapter(kind).services())
            .unwrap_or_default();
        let mut found = Vec::new();
        for service in services {
            let unit = Unit::Runtime(service.name);
            let label = self.label(name, unit)?;
            if installed.contains(&label) {
                found.push((unit, label));
            }
        }
        Ok(found)
    }

    /// Stops the sandbox's runtime services that are installed, `why`
    /// saying what for in the audit log, and keeps the others (the proxy,
    /// the namespace holder) and every open session running. Outside the
    /// lock, which a runtime service told to end needs to record its end.
    ///
    /// The removal stops only the runtime services found here, chosen by
    /// name on the listing it reads itself: one installed after this look,
    /// such as a namespace holder a session's `ensure_holder` installed and
    /// joined meanwhile, is not among them and stays as it is (ADR 0039).
    pub(super) fn pause_runtime(
        &self,
        by: &Actor,
        name: &SandboxName,
        why: &str,
    ) -> Result<Paused> {
        let stopping = self.installed_runtime_services(name)?;
        if stopping.is_empty() {
            return Ok(Paused {
                units: Vec::new(),
                others: Vec::new(),
            });
        }
        let labels: Vec<&ServiceLabel> = stopping.iter().map(|(_, l)| l).collect();
        let others: Vec<ServiceLabel> = self
            .installed_labels(name)?
            .into_iter()
            .filter(|l| !labels.contains(&l))
            .collect();
        self.audit.check()?;
        self.remove_services_where(
            by,
            name,
            why,
            IfUnrecorded::Stop,
            |l| labels.contains(&l),
            None,
            None,
        )?
        .into_result()?;
        Ok(Paused {
            units: stopping.into_iter().map(|(u, _)| u).collect(),
            others,
        })
    }

    /// Installs again the services `paused` names, as `sandbox start`
    /// installs them, unless the sandbox's other services were removed
    /// meanwhile, as by `sandbox stop`: then they stay removed.
    ///
    /// Nor while a runtime update of the sandbox runs, or one did not end
    /// (ADR 0074, proposed), asked in the sandbox's lifecycle turn as a
    /// `sandbox start` asks it: they would run beside its updater, on files
    /// it replaces. That update puts back the services it stopped when it
    /// ends; one that did not end leaves them to `sandbox start`.
    ///
    /// Refused beside an update that runs, what was paused is left to it
    /// ([`Engine::leave_paused`]): an update that ends before its step 6,
    /// which would have put them back with the rest, installs them again
    /// itself ([`Engine::put_back_paused`]).
    pub(super) fn resume_runtime(
        &self,
        by: &Actor,
        name: &SandboxName,
        paused: Paused,
    ) -> Result<()> {
        if paused.units.is_empty() {
            return Ok(());
        }
        let turn = self.lifecycle_turn(name)?;
        let running = self.update_running(name)?;
        if running || self.unfinished_update(name) {
            let mut what = format!(
                "its {} {} not installed again, as a runtime update of sandbox {name} runs or did not end and {} would run beside its updater. The update starts the services it stopped again when it ends; `enclos sandbox start {name}` starts them once no update runs",
                paused.names().join(" and "),
                match paused.units.len() {
                    1 => "was",
                    _ => "were",
                },
                match paused.units.len() {
                    1 => "it",
                    _ => "they",
                },
            );
            if running && let Err(e) = self.leave_paused(name, &paused.lines()) {
                what.push_str(&format!(
                    "; that they are left to the update could not be recorded ({e}), so it does not start them if it ends before stopping its services"
                ));
            }
            return Err(Error::Session { what });
        }
        let restarted = self.write(
            by,
            "services start",
            Some(name.to_string()),
            installed_again,
            |_lock| self.install_paused(name, &paused, false),
        );
        drop(turn);
        restarted.map(|_| ()).map_err(|error| Error::WithContext {
            what: format!(
                "its {} could not start again: {error}. `enclos sandbox start {name}` starts its services again",
                paused.names().join(" and ")
            ),
            error: Box::new(error),
        })
    }

    /// Installs again the services `paused` names, under the state lock,
    /// as `sandbox start` installs them, unless the sandbox's other services
    /// were removed meanwhile: `None` then. Given `missing`, only those not
    /// installed now.
    fn install_paused(
        &self,
        name: &SandboxName,
        paused: &Paused,
        missing: bool,
    ) -> Result<Option<Vec<ServiceLabel>>> {
        let installed = self.installed_labels(name)?;
        if paused.others.iter().any(|l| !installed.contains(l)) {
            return Ok(None);
        }
        let record = self.record(name)?;
        let store_env = self.service_store_env(&self.policy(name)?.snapshot.policy)?;
        self.create_logs_dir(name)?;
        let mut labels = Vec::new();
        for unit in &paused.units {
            let unit = self.service_unit(&record, *unit, &store_env)?;
            if missing && installed.contains(&unit.label) {
                continue;
            }
            self.services.start(&unit)?;
            labels.push(unit.label);
        }
        Ok(Some(labels))
    }

    /// For a runtime update that ends before its step 6, still holding its
    /// claim, with `error`: installs again, in the lifecycle turn, the
    /// runtime services an agent's command paused while the update held
    /// its claim and could not install again beside it ([`Engine::leave_paused`]),
    /// as that command's resume would have, unless the sandbox was stopped
    /// meanwhile. No updater runs beside them: this update's never started,
    /// and no other update starts while its claim is held. Returns `error`,
    /// saying too when they could not be installed again, which leaves them
    /// to `sandbox start`.
    pub(super) fn put_back_paused(&self, by: &Actor, name: &SandboxName, error: Error) -> Error {
        let not_back = |error: Error, why: String| Error::WithContext {
            what: format!(
                "{error}; runtime services an agent's command paused meanwhile could not be installed again ({why}): `enclos sandbox start {name}` starts them"
            ),
            error: Box::new(error),
        };
        let turn = match self.lifecycle_turn(name) {
            Ok(turn) => turn,
            Err(e) => return not_back(error, e.to_string()),
        };
        let left = match self.left_paused(name) {
            Ok(Some(left)) => left,
            Ok(None) => return error,
            Err(e) => return not_back(error, e.to_string()),
        };
        let paused = match self.record(name) {
            Ok(record) => Paused::read(&left, record.runtime),
            Err(e) => Err(e.to_string()),
        };
        let paused = match paused {
            Ok(paused) => paused,
            Err(why) => return not_back(error, why),
        };
        let put_back = match paused.units.is_empty() {
            true => Ok(()),
            false => self
                .write(
                    by,
                    "services start",
                    Some(name.to_string()),
                    installed_again,
                    |_lock| self.install_paused(name, &paused, true),
                )
                .map(|_| ()),
        }
        .and_then(|()| self.clear_left_paused(name));
        drop(turn);
        match put_back {
            Ok(()) => error,
            Err(e) => not_back(error, e.to_string()),
        }
    }
}

/// The runtime services `agent add` restarts once the agent exists, read
/// when it plans: Hermes's gateway serves only the agents that existed when
/// it started (design §9).
pub(super) struct Restart {
    installed: Vec<(Unit, ServiceLabel)>,
}

impl Restart {
    /// What the restart adds to the plan of adding `agent`: nothing when
    /// no runtime service is installed.
    pub(super) fn plan(&self, agent: &str) -> Vec<String> {
        let stop = self
            .installed
            .iter()
            .map(|(_, l)| format!("stop service {l}, which ends a chat in progress"));
        let start = self
            .installed
            .iter()
            .map(|(_, l)| format!("install service {l} again, so that it serves agent {agent}"));
        stop.chain(start).collect()
    }

    /// The confirmation `agent add` asks for while it would restart a
    /// service, `adding` naming what it does; `Ok` when it restarts none.
    pub(super) fn confirm(&self, adding: &str) -> Result<()> {
        if self.installed.is_empty() {
            return Ok(());
        }
        Err(Error::NeedsConfirmation {
            what: format!(
                "{adding}, which restarts the sandbox's service {} and so ends a chat in progress,",
                self.installed
                    .iter()
                    .map(|(u, _)| u.as_str())
                    .collect::<Vec<_>>()
                    .join(" and ")
            ),
        })
    }
}

impl Engine {
    /// The runtime services installed now, which `agent add` restarts once
    /// the agent exists; none while the sandbox is stopped.
    pub(super) fn plan_restart(&self, name: &SandboxName) -> Result<Restart> {
        Ok(Restart {
            installed: self.installed_runtime_services(name)?,
        })
    }

    /// Stops the runtime services `restart` names, and installs them again,
    /// as `sandbox start` does, so that they start after what `why` made;
    /// unless `sandbox stop` stopped the sandbox meanwhile. An error says
    /// how to start them.
    pub(super) fn restart_runtime(
        &self,
        by: &Actor,
        name: &SandboxName,
        restart: Restart,
        why: &str,
    ) -> Result<()> {
        if restart.installed.is_empty() {
            return Ok(());
        }
        let paused = self
            .pause_runtime(by, name, why)
            .map_err(|error| Error::WithContext {
                what: format!(
                    "its services could not be stopped to start again: {error}. `enclos sandbox start {name}` starts them again"
                ),
                error: Box::new(error),
            })?;
        self.resume_runtime(by, name, paused)
    }
}
