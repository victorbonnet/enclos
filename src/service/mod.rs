//! Background services (design §4, ADRs 0002, 0021): a sandbox's proxy and
//! the services its runtime declares, run by the operating system's service
//! manager while the user is logged in. There is no enclos daemon.

#[cfg(test)]
pub mod fake;
#[cfg(target_os = "macos")]
pub mod launchd;
mod linger;
pub mod systemd;

use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use crate::layout::Layout;

/// A service's name for the service manager, unique on the host:
/// `enclos.<install>.<sandbox>.<service>`, such as
/// `enclos.1f2e3d4c.home.proxy`. Lowercase letters, digits, dots and
/// hyphens only, so a label is safe as a file name and as a word on a
/// command line; the engine builds them, and a manager parses what it
/// finds installed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServiceLabel(String);

/// What every label starts with.
pub const LABEL_PREFIX: &str = "enclos.";

impl ServiceLabel {
    /// `text` as a label, when it is one.
    pub fn parse(text: &str) -> Option<ServiceLabel> {
        let safe = text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
        (safe && text.starts_with(LABEL_PREFIX) && text.len() > LABEL_PREFIX.len())
            .then(|| ServiceLabel(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The service's part, after the last dot: `proxy`, or the runtime's
    /// name for it.
    pub fn service(&self) -> &str {
        self.0.rsplit('.').next().unwrap_or_default()
    }
}

impl fmt::Display for ServiceLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

/// What a service belongs to, which says what removes it and what its stop
/// ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// A sandbox's: `enclos sandbox stop` removes it, and whatever it
    /// started that is still there once it ended is killed.
    Sandbox,
    /// The install's, the bridge (ADR 0042): `enclos app stop` removes it.
    /// A command it started, such as a runtime update asked from a device,
    /// goes on to its own end, as under a bridge in a terminal.
    Install,
}

impl Owner {
    /// The command that removes the unit, for the file's first line.
    fn removed_by(self) -> &'static str {
        match self {
            Owner::Sandbox => "enclos sandbox stop",
            Owner::Install => "enclos app stop",
        }
    }
}

/// One service, as enclos defines it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceUnit {
    pub label: ServiceLabel,
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// Where its standard output and error go.
    pub log: PathBuf,
    /// Variables it runs with; secrets never go here (ADR 0022).
    pub env: Vec<(String, String)>,
    /// How long the manager waits, after telling the program to end, before
    /// it kills it: the program may be stopping what it runs.
    pub stop_timeout: Duration,
    pub owner: Owner,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceStatus {
    Running {
        pid: u32,
    },
    /// Installed but not running now (between restarts, or exited).
    Loaded,
    /// The manager says it has no such service.
    NotLoaded,
}

/// What an installed unit is doing, as [`ServiceManager::run_state`] reads
/// it: for a caller that must tell a unit a failed stop ended from one it
/// left running, or one the manager is still ending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    /// It runs, or waits to be started again.
    Runs,
    /// The manager took a stop of it and has not finished it: it may not
    /// run in a moment, or may still.
    Stopping,
    /// It does not run and will not on its own, as
    /// [`ServiceManager::stopped_by_hand`] reads it.
    Stopped,
}

/// How `state check` names an installed unit that does not run and will
/// not on its own until later, as after a person stopped it by hand, in its
/// manager's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandStop {
    /// What one unit is called: `launchd job`.
    pub unit: &'static str,
    /// What such a unit is: `not loaded`.
    pub state: &'static str,
    /// What a person did to it: `unloaded by hand`.
    pub how: &'static str,
    /// When it runs again on its own: `the next login`.
    pub until: &'static str,
    /// What `sandbox start` does to every service: `loads`.
    pub again: &'static str,
}

impl HandStop {
    /// A unit the manager no longer has loaded, as after `launchctl
    /// bootout`, which launchd loads again at the next login.
    pub const UNLOADED: HandStop = HandStop {
        unit: "launchd job",
        state: "not loaded",
        how: "unloaded by hand",
        until: "the next login",
        again: "loads",
    };
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{what}")]
pub struct ServiceError {
    pub what: String,
}

/// The host's service manager: launchd or systemd. What the
/// engine relies on, for every implementation:
///
/// - `start` installs a unit so it runs now and again at each login, and
///   replaces a unit of the same label already installed. The manager
///   restarts the program after a non-zero exit or a signal, never after
///   exit 0, with a throttle between restarts: a proxy or a runtime that
///   stops serving exits with an error to be started again.
/// - `stop` tells the program to end, waits for it up to the unit's
///   `stop_timeout`, then kills it, and removes the unit; a label that is
///   not installed is not an error.
/// - `installed` lists what `start` installed and `stop` has not removed,
///   running or not.
pub trait ServiceManager {
    /// Whether this manager can install units now; the reason when not.
    fn available(&self) -> Result<(), ServiceError>;
    /// Whether `installed` shows what this manager runs; the reason when
    /// not, for a caller that expected something and got an empty list.
    fn can_list(&self) -> Result<(), ServiceError> {
        Ok(())
    }
    /// Installs the unit so it starts now and again at each login.
    fn start(&self, unit: &ServiceUnit) -> Result<(), ServiceError>;
    /// Stops the unit and removes it, so it does not start at login.
    fn stop(&self, label: &ServiceLabel) -> Result<(), ServiceError>;
    /// Whether the unit is installed and runs; an error when the manager
    /// cannot be asked, which is not the same as not loaded.
    fn status(&self, label: &ServiceLabel) -> Result<ServiceStatus, ServiceError>;
    /// The labels installed and not removed yet that start with `prefix`,
    /// whether or not they run.
    fn installed(&self, prefix: &str) -> Result<Vec<ServiceLabel>, ServiceError>;
    /// Whether `label`, installed, does not run and will not on its own
    /// until what [`ServiceManager::hand_stop`] names, as after a person
    /// stopped it. By default, when the manager does not have it loaded.
    fn stopped_by_hand(&self, label: &ServiceLabel) -> Result<bool, ServiceError> {
        Ok(self.status(label)? == ServiceStatus::NotLoaded)
    }
    /// What `label`, installed, is doing now. By default from
    /// [`ServiceManager::stopped_by_hand`]: a manager that cannot tell a
    /// stop under way says such a unit runs.
    fn run_state(&self, label: &ServiceLabel) -> Result<RunState, ServiceError> {
        Ok(match self.stopped_by_hand(label)? {
            true => RunState::Stopped,
            false => RunState::Runs,
        })
    }
    /// The words for a unit [`ServiceManager::stopped_by_hand`] finds.
    fn hand_stop(&self) -> HandStop {
        HandStop::UNLOADED
    }
    /// The command a user runs to remove `var` from this manager's own
    /// environment.
    fn unset_env_command(&self, var: &str) -> String;
    /// The command a user runs to stop `labels`, in that order, leaving them
    /// installed: for when enclos cannot, as before its database is upgraded.
    fn stop_command(&self, labels: &[ServiceLabel]) -> String;
    /// What `enclos doctor` shows of how this manager runs services on
    /// this host, such as whether they outlive a logout. Nothing by default.
    fn host_checks(&self) -> Vec<crate::host::HostCheck> {
        Vec::new()
    }
}

/// `labels`, each followed by `end`, as words of a command line.
fn words(labels: &[ServiceLabel], end: &str) -> String {
    let words: Vec<String> = labels.iter().map(|l| format!("{l}{end}")).collect();
    words.join(" ")
}

/// This host's service manager: launchd on macOS, systemd on Linux. Other
/// systems have none, and refuse to start services.
#[cfg(target_os = "macos")]
pub fn host(layout: &Layout) -> Box<dyn ServiceManager> {
    Box::new(launchd::Launchd::for_user(layout.user_home()))
}

/// This host's service manager: launchd on macOS, systemd on Linux. Other
/// systems have none, and refuse to start services.
#[cfg(target_os = "linux")]
pub fn host(layout: &Layout) -> Box<dyn ServiceManager> {
    Box::new(systemd::Systemd::for_user(layout.units_dir()))
}

/// This host's service manager: launchd on macOS, systemd on Linux. Other
/// systems have none, and refuse to start services.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn host(_layout: &Layout) -> Box<dyn ServiceManager> {
    Box::new(Unsupported {
        why: "enclos runs background services only on macOS and Linux",
    })
}

/// A service manager that refuses every start and has nothing installed:
/// on a system enclos has none for, and in an engine built without one, so
/// tests never reach the host's.
pub struct Unsupported {
    pub(crate) why: &'static str,
}

impl ServiceManager for Unsupported {
    fn available(&self) -> Result<(), ServiceError> {
        Err(ServiceError {
            what: self.why.to_owned(),
        })
    }

    fn start(&self, unit: &ServiceUnit) -> Result<(), ServiceError> {
        Err(ServiceError {
            what: format!("cannot start {}: {}", unit.label, self.why),
        })
    }

    fn stop(&self, _label: &ServiceLabel) -> Result<(), ServiceError> {
        Ok(())
    }

    fn status(&self, _label: &ServiceLabel) -> Result<ServiceStatus, ServiceError> {
        Ok(ServiceStatus::NotLoaded)
    }

    fn installed(&self, _prefix: &str) -> Result<Vec<ServiceLabel>, ServiceError> {
        Ok(Vec::new())
    }

    fn unset_env_command(&self, var: &str) -> String {
        format!("unset {var} where the service runs")
    }

    fn stop_command(&self, labels: &[ServiceLabel]) -> String {
        format!("stop {}", words(labels, ""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    #[test]
    fn this_system_has_no_service_manager() {
        let host = host(&Layout::at("/home/alice/.enclos"));
        let err = host.available().unwrap_err();
        assert!(err.what.contains("only on macOS and Linux"), "{err}");
        assert!(host.installed(LABEL_PREFIX).unwrap().is_empty());
    }

    #[test]
    fn a_label_is_a_safe_word_under_the_enclos_prefix() {
        let label = ServiceLabel::parse("enclos.1f2e3d4c.home.proxy").unwrap();
        assert_eq!(label.service(), "proxy");
        assert_eq!(label.to_string(), "enclos.1f2e3d4c.home.proxy");
        for bad in [
            "",
            "enclos.",
            "com.example.other",
            "enclos.1f2e3d4c.home/proxy",
            "enclos.1f2e3d4c.Home.proxy",
            "enclos.1f2e3d4c.home.proxy ",
        ] {
            assert!(ServiceLabel::parse(bad).is_none(), "{bad:?}");
        }
    }
}
