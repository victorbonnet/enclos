//! A service manager for tests: it records what it was asked and runs
//! nothing.

use std::cell::RefCell;

use super::{RunState, ServiceError, ServiceLabel, ServiceManager, ServiceStatus, ServiceUnit};

#[derive(Default)]
pub struct FakeServices {
    pub started: RefCell<Vec<ServiceUnit>>,
    /// The process each `status` of a started label finds, the next first;
    /// once used up, such a label is loaded and does not run.
    pub pids: RefCell<std::collections::VecDeque<u32>>,
    pub stopped: RefCell<Vec<ServiceLabel>>,
    /// Starts of labels ending with this fail.
    pub refuse: RefCell<Option<String>>,
    /// Stops of labels ending with this fail.
    pub refuse_stop: RefCell<Option<String>>,
    /// `refuse_stop` refuses one stop only, then is cleared, as a unit that
    /// did not stop in time once and stops when asked again.
    pub refuse_stop_once: RefCell<bool>,
    /// Stops of labels ending with this end the job, then fail to remove
    /// the unit: as `systemctl stop` that worked before `disable` or the
    /// unit file's removal failed, or launchd's `bootout` before the job
    /// file's removal did. The stop fails, and the label stays installed
    /// and not loaded (in `unloaded`), so it reads as stopped by hand. Not
    /// in `stopped`, which holds the stops that worked.
    pub strand: RefCell<Option<String>>,
    /// `strand` strands one stop only, then is cleared, as a removal that
    /// works when tried again.
    pub strand_once: RefCell<bool>,
    /// Stops of labels ending with this fail while the manager goes on
    /// ending the job: as `systemctl stop` that timed out with the unit
    /// `deactivating`, or launchd's `bootout` still loaded at the end of the
    /// wait. The label stays installed and reads as being stopped (in
    /// `stopping`); its jobs keep running.
    pub unfinished: RefCell<Option<String>>,
    /// `unfinished` leaves one stop unfinished only, then is cleared, as a
    /// stop asked again that waits for the first to end.
    pub unfinished_once: RefCell<bool>,
    /// Stops of labels ending with this end the job and remove the unit,
    /// then fail: as systemd's `stop` that deleted the unit file and then
    /// failed at `daemon-reload`. The label is no longer installed, and not
    /// in `stopped`, which holds the stops that worked.
    pub remove_then_fail: RefCell<Option<String>>,
    /// Labels `run_state` reports as being stopped. `stop` that works
    /// clears them.
    pub stopping: RefCell<Vec<ServiceLabel>>,
    /// Runs after each stop that worked, given its label, for a test to act
    /// in between.
    pub on_stop: RefCell<Option<Meanwhile>>,
    /// Runs after each stop `refuse_stop` refused, given its label, for a
    /// test to act in between.
    pub on_refused_stop: RefCell<Option<Meanwhile>>,
    /// Runs after each stop that failed through `strand`, `unfinished` or
    /// `remove_then_fail`, given its label, for a test to act in between.
    pub on_failed_stop: RefCell<Option<Meanwhile>>,
    /// Runs after each start that worked, given its label, as the job the
    /// manager would start.
    pub on_start: RefCell<Option<Meanwhile>>,
    /// Processes a test started to stand in for a unit's job: stopping the
    /// unit ends and reaps them, as launchd's `bootout` waits for the job
    /// to exit.
    pub jobs: RefCell<Vec<(ServiceLabel, std::process::Child)>>,
    /// Listing the installed units fails, as when launchd does not answer.
    pub refuse_installed: RefCell<bool>,
    /// `refuse_installed` refuses one listing only, then is cleared, as a
    /// manager that did not answer once.
    pub refuse_installed_once: RefCell<bool>,
    /// Runs at the start of each listing of the installed units, before it
    /// answers or is refused, for a test to act in between.
    pub on_installed: RefCell<Option<Box<dyn Fn()>>>,
    /// Runs after each `run_state` that answered, given its label, for a
    /// test to act in between.
    pub on_run_state: RefCell<Option<Meanwhile>>,
    /// Labels `status` reports as not loaded, whatever `started` holds, as
    /// after `launchctl bootout` left the job file. `installed` lists them
    /// only while they are in `started`; `stop` clears them, as launchd's
    /// does by removing the file, and `start` does not.
    pub unloaded: RefCell<Vec<ServiceLabel>>,
    /// Asking a unit's status fails, as when launchctl cannot answer.
    pub refuse_status: RefCell<bool>,
    /// The manager is not available, as with no login session.
    pub refuse_available: RefCell<bool>,
    /// `installed` cannot be trusted, as when the manager reads another
    /// folder than this process.
    pub refuse_list: RefCell<bool>,
}

pub type Meanwhile = Box<dyn Fn(&ServiceLabel)>;

impl FakeServices {
    /// As if a unit were installed, by an earlier enclos or by hand.
    pub fn seed(&self, label: &str) {
        self.started.borrow_mut().push(ServiceUnit {
            label: ServiceLabel::parse(label).unwrap(),
            program: "/usr/local/bin/enclos".into(),
            args: Vec::new(),
            log: "/dev/null".into(),
            env: Vec::new(),
            stop_timeout: std::time::Duration::ZERO,
            owner: super::Owner::Sandbox,
        });
    }

    /// Runs `on_failed_stop` for `label`, if set.
    fn failed_stop(&self, label: &ServiceLabel) {
        if let Some(meanwhile) = self.on_failed_stop.borrow().as_ref() {
            meanwhile(label);
        }
    }

    /// Ends and reaps the processes standing in for `label`'s job.
    fn end_jobs(&self, label: &ServiceLabel) {
        for (_, mut job) in self.jobs.borrow_mut().extract_if(.., |(l, _)| l == label) {
            let _ = job.kill();
            let _ = job.wait();
        }
    }
}

impl ServiceManager for FakeServices {
    fn available(&self) -> Result<(), ServiceError> {
        if *self.refuse_available.borrow() {
            return Err(ServiceError {
                what: "launchd has no login session".into(),
            });
        }
        Ok(())
    }

    fn can_list(&self) -> Result<(), ServiceError> {
        if *self.refuse_list.borrow() {
            return Err(ServiceError {
                what: "the manager looks elsewhere".into(),
            });
        }
        Ok(())
    }

    fn start(&self, unit: &ServiceUnit) -> Result<(), ServiceError> {
        if let Some(end) = self.refuse.borrow().as_deref()
            && unit.label.as_str().ends_with(end)
        {
            return Err(ServiceError {
                what: format!("refused {}", unit.label),
            });
        }
        // As launchd's `start`, a unit already there is replaced.
        self.started.borrow_mut().retain(|u| u.label != unit.label);
        self.started.borrow_mut().push(unit.clone());
        if let Some(meanwhile) = self.on_start.borrow().as_ref() {
            meanwhile(&unit.label);
        }
        Ok(())
    }

    fn stop(&self, label: &ServiceLabel) -> Result<(), ServiceError> {
        let refused = self
            .refuse_stop
            .borrow()
            .as_deref()
            .is_some_and(|end| label.as_str().ends_with(end));
        if refused {
            if *self.refuse_stop_once.borrow() {
                *self.refuse_stop.borrow_mut() = None;
            }
            if let Some(meanwhile) = self.on_refused_stop.borrow().as_ref() {
                meanwhile(label);
            }
            return Err(ServiceError {
                what: format!("would not stop {label}"),
            });
        }
        let stranded = self
            .strand
            .borrow()
            .as_deref()
            .is_some_and(|end| label.as_str().ends_with(end));
        if stranded {
            if *self.strand_once.borrow() {
                *self.strand.borrow_mut() = None;
            }
            self.end_jobs(label);
            if !self.unloaded.borrow().contains(label) {
                self.unloaded.borrow_mut().push(label.clone());
            }
            self.failed_stop(label);
            return Err(ServiceError {
                what: format!("stopped {label}, then could not remove its unit file"),
            });
        }
        let unfinished = self
            .unfinished
            .borrow()
            .as_deref()
            .is_some_and(|end| label.as_str().ends_with(end));
        if unfinished {
            if *self.unfinished_once.borrow() {
                *self.unfinished.borrow_mut() = None;
            }
            if !self.stopping.borrow().contains(label) {
                self.stopping.borrow_mut().push(label.clone());
            }
            self.failed_stop(label);
            return Err(ServiceError {
                what: format!("{label} was still stopping when the wait for it ended"),
            });
        }
        let removed_then_failed = self
            .remove_then_fail
            .borrow()
            .as_deref()
            .is_some_and(|end| label.as_str().ends_with(end));
        self.started.borrow_mut().retain(|u| u.label != *label);
        self.unloaded.borrow_mut().retain(|l| l != label);
        self.stopping.borrow_mut().retain(|l| l != label);
        if removed_then_failed {
            self.end_jobs(label);
            self.failed_stop(label);
            return Err(ServiceError {
                what: format!("removed {label}, then the manager could not reload"),
            });
        }
        self.stopped.borrow_mut().push(label.clone());
        self.end_jobs(label);
        if let Some(meanwhile) = self.on_stop.borrow().as_ref() {
            meanwhile(label);
        }
        Ok(())
    }

    fn status(&self, label: &ServiceLabel) -> Result<ServiceStatus, ServiceError> {
        if *self.refuse_status.borrow() {
            return Err(ServiceError {
                what: "launchctl did not answer".into(),
            });
        }
        if self.unloaded.borrow().contains(label) {
            return Ok(ServiceStatus::NotLoaded);
        }
        Ok(if self.started.borrow().iter().any(|u| u.label == *label) {
            match self.pids.borrow_mut().pop_front() {
                Some(pid) => ServiceStatus::Running { pid },
                None => ServiceStatus::Loaded,
            }
        } else {
            ServiceStatus::NotLoaded
        })
    }

    fn run_state(&self, label: &ServiceLabel) -> Result<RunState, ServiceError> {
        let stopped = self.stopped_by_hand(label)?;
        let state = match (self.stopping.borrow().contains(label), stopped) {
            (true, _) => RunState::Stopping,
            (false, true) => RunState::Stopped,
            (false, false) => RunState::Runs,
        };
        if let Some(meanwhile) = self.on_run_state.borrow().as_ref() {
            meanwhile(label);
        }
        Ok(state)
    }

    fn installed(&self, prefix: &str) -> Result<Vec<ServiceLabel>, ServiceError> {
        if let Some(meanwhile) = self.on_installed.borrow().as_ref() {
            meanwhile();
        }
        if *self.refuse_installed.borrow() {
            if *self.refuse_installed_once.borrow() {
                *self.refuse_installed.borrow_mut() = false;
            }
            return Err(ServiceError {
                what: "the service manager did not answer".into(),
            });
        }
        Ok(self
            .started
            .borrow()
            .iter()
            .map(|u| u.label.clone())
            .filter(|l| l.as_str().starts_with(prefix))
            .collect())
    }

    fn stop_command(&self, labels: &[ServiceLabel]) -> String {
        format!("stop {}", super::words(labels, ""))
    }

    fn unset_env_command(&self, var: &str) -> String {
        format!("fake-manager unset {var}")
    }
}

/// Shared, so a test keeps a handle on what the engine asked.
impl ServiceManager for std::rc::Rc<FakeServices> {
    fn available(&self) -> Result<(), ServiceError> {
        self.as_ref().available()
    }

    fn can_list(&self) -> Result<(), ServiceError> {
        (**self).can_list()
    }

    fn start(&self, unit: &ServiceUnit) -> Result<(), ServiceError> {
        self.as_ref().start(unit)
    }

    fn stop(&self, label: &ServiceLabel) -> Result<(), ServiceError> {
        self.as_ref().stop(label)
    }

    fn status(&self, label: &ServiceLabel) -> Result<ServiceStatus, ServiceError> {
        self.as_ref().status(label)
    }

    fn installed(&self, prefix: &str) -> Result<Vec<ServiceLabel>, ServiceError> {
        self.as_ref().installed(prefix)
    }

    fn run_state(&self, label: &ServiceLabel) -> Result<RunState, ServiceError> {
        self.as_ref().run_state(label)
    }

    fn unset_env_command(&self, var: &str) -> String {
        self.as_ref().unset_env_command(var)
    }

    fn stop_command(&self, labels: &[ServiceLabel]) -> String {
        self.as_ref().stop_command(labels)
    }
}
