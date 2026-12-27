//! One service at a time for the Linux update coordinator. The caller holds
//! the same-user writer lock and journals which services ran before stopping
//! any. ServiceRecovery owns a separate, whole-inventory transaction.
//!
//! Rebuild the definitions from trusted install state on resume, including
//! after putting the old binary back at its installed path. This port neither
//! restores files nor determines which version a running process uses.
//! A stopped service is left alone even if its file remains. This does
//! not prevent a later login from starting it. A single Runs observation
//! includes services awaiting restart and is no sustained health check.

use std::collections::BTreeMap;
use std::path::Path;

use super::PortError;
use super::adapters::UpdateUnits;
use crate::layout::Layout;
use crate::model::sandbox::is_short_name;
use crate::service::{LABEL_PREFIX, Owner, RunState, ServiceLabel, ServiceManager, ServiceUnit};

pub struct ManagerUnits<'a> {
    manager: &'a dyn ServiceManager,
    units: BTreeMap<&'a ServiceLabel, &'a ServiceUnit>,
}

fn refuse(what: impl Into<String>) -> PortError {
    PortError { what: what.into() }
}

impl<'a> ManagerUnits<'a> {
    /// Supply only engine-built definitions for services selected to run
    /// again. Neither manager listings nor journal labels grant membership.
    /// The caller is trusted for the arguments, environment and log paths.
    /// The manager cannot attest to the contents of a same-label unit.
    pub fn new(
        manager: &'a dyn ServiceManager,
        layout: &Layout,
        binary: &Path,
        definitions: &'a [ServiceUnit],
    ) -> Result<Self, PortError> {
        if definitions.is_empty() {
            return Err(refuse("no services selected for the update"));
        }
        let install = layout.install_id().map_err(|e| refuse(e.to_string()))?;
        let prefix = format!("{LABEL_PREFIX}{install}.");
        let env = layout.env();
        let mut units = BTreeMap::new();
        for unit in definitions {
            let label = &unit.label;
            let belongs = match (unit.owner, label.as_str().strip_prefix(&prefix)) {
                (Owner::Install, Some("bridge")) => true,
                (Owner::Sandbox, Some(name)) => {
                    name.split_once('.').is_some_and(|(sandbox, service)| {
                        is_short_name(sandbox) && is_short_name(service)
                    })
                }
                _ => false,
            };
            if !belongs
                || !binary.is_absolute()
                || unit.program != binary
                || !unit.env.starts_with(&env)
            {
                return Err(refuse(format!(
                    "{label} does not match the update installation"
                )));
            }
            if units.insert(label, unit).is_some() {
                return Err(refuse(format!("duplicate update service {label}")));
            }
        }
        Ok(Self { manager, units })
    }

    fn unit(&self, label: &ServiceLabel) -> Result<&ServiceUnit, PortError> {
        self.units
            .get(label)
            .copied()
            .ok_or_else(|| refuse(format!("{label} was not selected for the update")))
    }

    // A missing file alone does not prove that the manager stopped the job.
    // Refuse to replace a running service missing from the install directory.
    fn runs(&self, label: &ServiceLabel) -> Result<bool, PortError> {
        let failed = |e: crate::service::ServiceError| refuse(format!("cannot check {label}: {e}"));
        self.manager.can_list().map_err(failed)?;
        let installed = self
            .manager
            .installed(label.as_str())
            .map_err(failed)?
            .contains(label);
        match self.manager.run_state(label).map_err(failed)? {
            RunState::Stopped => Ok(false),
            RunState::Runs if installed => Ok(true),
            RunState::Runs => Err(refuse(format!(
                "{label} runs without an installed definition"
            ))),
            RunState::Stopping => Err(refuse(format!("{label} is still stopping"))),
        }
    }
}

impl UpdateUnits for ManagerUnits<'_> {
    fn stop(&self, label: &ServiceLabel) -> Result<(), PortError> {
        self.unit(label)?;
        if self.runs(label)? {
            self.manager
                .stop(label)
                .map_err(|e| refuse(format!("cannot stop {label}: {e}")))?;
        }
        Ok(())
    }

    fn start(&self, label: &ServiceLabel) -> Result<(), PortError> {
        let unit = self.unit(label)?;
        if !self.runs(label)? {
            self.manager
                .start(unit)
                .map_err(|e| refuse(format!("cannot start {label}: {e}")))?;
            if !self.runs(label)? {
                return Err(refuse(format!("{label} did not start")));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::Duration;

    use super::*;
    use crate::service::fake::FakeServices;

    const BINARY: &str = "/opt/enclos/bin/enclos";

    fn definition(layout: &Layout, name: &str) -> ServiceUnit {
        let install = layout.install_id().unwrap();
        ServiceUnit {
            label: ServiceLabel::parse(&format!("enclos.{install}.{name}")).unwrap(),
            program: BINARY.into(),
            args: vec!["holder".into(), "run".into(), "home".into()],
            log: layout.data().join("holder.log"),
            env: layout.env(),
            stop_timeout: Duration::from_secs(30),
            owner: Owner::Sandbox,
        }
    }

    fn port<'a>(
        manager: &'a FakeServices,
        layout: &Layout,
        units: &'a [ServiceUnit],
    ) -> ManagerUnits<'a> {
        ManagerUnits::new(manager, layout, Path::new(BINARY), units).unwrap()
    }

    #[test]
    fn rejects_empty_duplicate_and_mismatched_definitions_before_any_command() {
        let manager = FakeServices::default();
        let layout = Layout::at("/fixture/install");
        let unit = definition(&layout, "home.holder");
        let rejects = |units: &[ServiceUnit]| {
            assert!(ManagerUnits::new(&manager, &layout, Path::new(BINARY), units).is_err());
        };
        rejects(&[]);
        rejects(&[unit.clone(), unit.clone()]);
        for name in ["update", "bridge", "home.", "home.extra.holder"] {
            rejects(&[definition(&layout, name)]);
        }
        let mut foreign = unit.clone();
        foreign.label = definition(&Layout::at("/fixture/other"), "home.holder").label;
        rejects(&[foreign]);
        let mut wrong_program = unit.clone();
        wrong_program.program = "/other/enclos".into();
        rejects(&[wrong_program]);
        let mut wrong_install = unit;
        wrong_install.env.clear();
        rejects(&[wrong_install]);
        assert!(manager.started.borrow().is_empty());
        assert!(manager.stopped.borrow().is_empty());
    }

    #[test]
    fn installed_neighbors_and_other_installs_never_join_the_allowlist() {
        let manager = FakeServices::default();
        let layout = Layout::at("/fixture/install");
        let units = [definition(&layout, "home.holder")];
        let port = port(&manager, &layout, &units);
        manager
            .on_installed
            .replace(Some(Box::new(|| panic!("unexpected listing"))));
        manager
            .on_run_state
            .replace(Some(Box::new(|_| panic!("unexpected state read"))));
        for other in [
            definition(&layout, "home.holder-extra"),
            definition(&layout, "update"),
            definition(&Layout::at("/fixture/other"), "home.holder"),
        ] {
            manager.seed(other.label.as_str());
            assert!(port.stop(&other.label).is_err());
            assert!(port.start(&other.label).is_err());
        }
        assert!(manager.stopped.borrow().is_empty());
        assert_eq!(manager.started.borrow().len(), 3);
    }

    #[test]
    fn retries_read_manager_state_and_reinstall_only_the_selected_definition() {
        let manager = FakeServices::default();
        let layout = Layout::at("/fixture/install");
        let mut bridge = definition(&layout, "bridge");
        bridge.owner = Owner::Install;
        bridge.args = vec!["app".into(), "serve".into()];
        let units = [definition(&layout, "home.holder"), bridge];
        manager.started.replace(units.to_vec());
        let calls = Rc::new(RefCell::new(Vec::new()));
        let log = calls.clone();
        manager
            .on_installed
            .replace(Some(Box::new(move || log.borrow_mut().push("list"))));
        for (hook, command) in [
            (&manager.on_run_state, "state"),
            (&manager.on_stop, "stop"),
            (&manager.on_start, "start"),
        ] {
            let log = calls.clone();
            hook.replace(Some(Box::new(move |_| log.borrow_mut().push(command))));
        }
        let label = &units[0].label;
        for _ in 0..2 {
            port(&manager, &layout, &units).stop(label).unwrap();
        }
        assert_eq!(*manager.started.borrow(), [units[1].clone()]);
        for _ in 0..2 {
            port(&manager, &layout, &units).start(label).unwrap();
        }
        assert_eq!(
            *manager.started.borrow(),
            [units[1].clone(), units[0].clone()]
        );
        assert_eq!(
            *calls.borrow(),
            [
                "list", "state", "stop", "list", "state", "list", "state", "start", "list",
                "state", "list", "state",
            ]
        );
    }

    #[test]
    fn a_stopped_but_installed_service_is_left_alone() {
        let manager = FakeServices::default();
        let layout = Layout::at("/fixture/install");
        let units = [definition(&layout, "home.holder")];
        let label = &units[0].label;
        manager.started.replace(units.to_vec());
        manager.unloaded.borrow_mut().push(label.clone());
        let port = port(&manager, &layout, &units);
        port.stop(label).unwrap();
        assert!(manager.stopped.borrow().is_empty());
        assert_eq!(*manager.started.borrow(), units);
    }

    #[test]
    fn uncertain_state_refuses_both_operations() {
        let manager = FakeServices::default();
        let layout = Layout::at("/fixture/install");
        let units = [definition(&layout, "home.holder")];
        let label = &units[0].label;
        manager.started.replace(units.to_vec());
        let port = port(&manager, &layout, &units);
        for (flag, reason) in [
            (&manager.refuse_list, "looks elsewhere"),
            (&manager.refuse_installed, "did not answer"),
            (&manager.refuse_status, "did not answer"),
        ] {
            flag.replace(true);
            assert!(port.stop(label).unwrap_err().what.contains(reason));
            assert!(port.start(label).unwrap_err().what.contains(reason));
            flag.replace(false);
        }
        manager.stopping.borrow_mut().push(label.clone());
        assert!(
            port.stop(label)
                .unwrap_err()
                .what
                .contains("still stopping")
        );
        assert!(
            port.start(label)
                .unwrap_err()
                .what
                .contains("still stopping")
        );
        assert!(manager.stopped.borrow().is_empty());
        assert_eq!(*manager.started.borrow(), units);
    }

    #[test]
    fn a_failed_command_may_have_taken_effect() {
        let manager = FakeServices::default();
        let layout = Layout::at("/fixture/install");
        let units = [definition(&layout, "home.holder")];
        let label = &units[0].label;
        let port = port(&manager, &layout, &units);
        manager.started.replace(units.to_vec());
        manager.remove_then_fail.replace(Some(label.to_string()));
        assert!(
            port.stop(label)
                .unwrap_err()
                .what
                .contains("could not reload")
        );
        port.stop(label).unwrap();
        manager.refuse.replace(Some(label.to_string()));
        assert!(port.start(label).unwrap_err().what.contains("refused"));
        manager.refuse.replace(None);
        manager.unloaded.borrow_mut().push(label.clone());
        assert!(
            port.start(label)
                .unwrap_err()
                .what
                .contains("did not start")
        );
        manager.unloaded.borrow_mut().clear();
        port.start(label).unwrap();
        assert_eq!(*manager.started.borrow(), units);
    }
}
