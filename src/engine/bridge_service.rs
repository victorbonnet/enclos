//! The bridge as a service of the install (ADR 0042): `enclos app start`
//! installs it, so it runs now and at each login, and `enclos app stop`
//! removes it. It runs `enclos app serve`, as a person does in a terminal.

use std::fs::{File, OpenOptions, TryLockError};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::Engine;
use crate::error::{Error, Result};
use crate::layout::LayoutError;
use crate::model::audit::{Actor, Intent, Outcome};
use crate::model::secret::StoreName;
use crate::service::{LABEL_PREFIX, Owner, ServiceLabel, ServiceStatus, ServiceUnit};

/// How long `app start` waits for the bridge to listen, which it does
/// before it reads the agents' tokens or asks its transport anything.
const LISTEN_WAIT: Duration = Duration::from_secs(30);
const LISTEN_POLL: Duration = Duration::from_millis(100);
/// How long the port of a bridge just stopped may take to be free.
const FREE_WAIT: Duration = Duration::from_secs(5);
/// How long the service manager waits for the bridge to end before it
/// kills it: it ends at once when told to, or once a session it waits for
/// has ended (`end_when_told`).
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// Where a bridge listens, and for which transport.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Listens {
    port: u16,
    transport: String,
}

/// What `app start` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeStarted {
    pub label: ServiceLabel,
    /// Whether a bridge service was installed before, which this replaced.
    pub replaced: bool,
    pub log: PathBuf,
}

/// Whether the bridge is a service here, and what it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeService {
    /// None is installed. A bridge may still run in a terminal.
    NotInstalled,
    Running {
        pid: u32,
    },
    /// Installed and not running now: between restarts, or stopped by hand.
    NotRunning,
}

impl Engine {
    /// The service manager's label of the install's bridge. No sandbox's
    /// service has it: theirs have a part more, after the sandbox's name.
    pub fn bridge_label(&self) -> Result<ServiceLabel> {
        let text = format!("{LABEL_PREFIX}{}.bridge", self.layout.install_id()?);
        Ok(ServiceLabel::parse(&text).expect("a label is built from short names"))
    }

    /// Where the bridge, run as a service, writes what it says.
    pub fn bridge_log(&self) -> PathBuf {
        self.layout.app_bridge_log()
    }

    fn bridge_installed(&self, label: &ServiceLabel) -> Result<bool> {
        Ok(self.services.installed(label.as_str())?.contains(label))
    }

    /// Whether the bridge is a service here, and whether it runs.
    pub fn bridge_service(&self) -> Result<BridgeService> {
        let label = self.bridge_label()?;
        if !self.bridge_installed(&label)? {
            return Ok(BridgeService::NotInstalled);
        }
        Ok(match self.services.status(&label)? {
            ServiceStatus::Running { pid } => BridgeService::Running { pid },
            ServiceStatus::Loaded | ServiceStatus::NotLoaded => BridgeService::NotRunning,
        })
    }

    /// Installs the bridge as a service listening on `port` through
    /// `transport`, replacing the one installed, and waits until it
    /// listens. Refused with nothing changed when something else has the
    /// port, such as a bridge in a terminal. A first one that does not come
    /// to listen is removed again, so none is left failing at each login;
    /// where one was installed, one stays: the one before when it listened
    /// elsewhere, else the new one, which the service manager tries again.
    pub fn start_bridge(&self, by: &Actor, port: u16, transport: &str) -> Result<BridgeStarted> {
        self.start_bridge_within(by, port, transport, LISTEN_WAIT)
    }

    pub(super) fn start_bridge_within(
        &self,
        by: &Actor,
        port: u16,
        transport: &str,
        wait: Duration,
    ) -> Result<BridgeStarted> {
        if port == 0 {
            return Err(failed(
                "the bridge needs a port of its own: give --port a number from 1 to 65535".into(),
            ));
        }
        self.services.available()?;
        let label = self.bridge_label()?;
        let asked = Listens {
            port,
            transport: transport.to_owned(),
        };
        self.write_in_its_turn(
            by,
            "app start",
            &label,
            |_: &BridgeStarted| format!("the bridge listens on 127.0.0.1:{port}"),
            || self.put_bridge(&label, &asked, wait),
        )
    }

    fn put_bridge(
        &self,
        label: &ServiceLabel,
        asked: &Listens,
        wait: Duration,
    ) -> Result<BridgeStarted> {
        let port = asked.port;
        let log = self.bridge_log();
        let unit = self.bridge_unit(label, asked)?;
        let replaced = self.bridge_installed(label)?;
        let before = replaced.then(|| self.recorded_bridge()).flatten();
        // The port is the installed bridge's own when that one runs, and
        // was started on it as far as is known.
        let its_own = replaced
            && before.as_ref().is_none_or(|b| b.port == port)
            && matches!(self.services.status(label)?, ServiceStatus::Running { .. });
        if !its_own && !port_is_free(port) {
            return Err(failed(format!(
                "something already listens on 127.0.0.1:{port}. If it is a bridge in a terminal (`enclos app serve`), stop it with Ctrl-C and try again; else give another --port. Nothing was changed"
            )));
        }
        private_log(&log)?;
        if replaced {
            self.services.stop(label)?;
        }
        let why = match !replaced || within(FREE_WAIT, || port_is_free(port)) {
            true => self.run_bridge(&unit, port, wait),
            false => Some(format!("something else listens on 127.0.0.1:{port}")),
        };
        let Some(why) = why else {
            self.record_bridge(asked);
            return Ok(BridgeStarted {
                label: label.clone(),
                replaced,
                log,
            });
        };
        let left = match (replaced, before.filter(|b| b != asked)) {
            (false, _) => match self.services.stop(label) {
                Ok(()) => "The service was removed".to_owned(),
                Err(e) => {
                    format!("The service could not be removed ({e}): run `enclos app stop`")
                }
            },
            (true, Some(before)) => {
                let again = self.bridge_unit(label, &before)?;
                match self.run_bridge(&again, before.port, wait) {
                    None => format!(
                        "The bridge that ran before runs again, on 127.0.0.1:{}",
                        before.port
                    ),
                    Some(e) => self.left_installed(label, &format!(
                        "The bridge that ran before, on 127.0.0.1:{}, did not start again either: {e}. ",
                        before.port
                    )),
                }
            }
            (true, None) => {
                // Not there when the port was not free or the manager
                // refused it: put back, so a bridge still starts at login.
                if !self.bridge_installed(label)? {
                    let _ = self.services.start(&unit);
                }
                self.left_installed(label, "")
            }
        };
        Err(failed(format!(
            "the bridge did not start: {why}. {left}. What it said is in {}",
            log.display()
        )))
    }

    /// `said`, then whether the service that replaced another is there.
    fn left_installed(&self, label: &ServiceLabel, said: &str) -> String {
        match self.bridge_installed(label) {
            Ok(true) => format!(
                "{said}Its service is left installed and is tried again, at the latest at the next login; `enclos app stop` removes it"
            ),
            _ => format!("{said}No bridge service is installed now: run `enclos app start` again"),
        }
    }

    /// Starts `unit` and waits until it listens: why it does not, if so.
    fn run_bridge(&self, unit: &ServiceUnit, port: u16, wait: Duration) -> Option<String> {
        if let Err(e) = self.services.start(unit) {
            return Some(e.to_string());
        }
        (!within(wait, || self.bridge_listens(&unit.label, port))).then(|| {
            format!(
                "it did not listen on 127.0.0.1:{port} within {} s",
                wait.as_secs()
            )
        })
    }

    /// Stops the bridge's service and removes it: whether one was there. A
    /// bridge in a terminal is not touched.
    pub fn stop_bridge(&self, by: &Actor) -> Result<bool> {
        let label = self.bridge_label()?;
        self.write_in_its_turn(
            by,
            "app stop",
            &label,
            |removed: &bool| match removed {
                true => "the bridge's service stopped and removed".to_owned(),
                false => "no bridge service to remove".to_owned(),
            },
            || {
                let there = self.bridge_installed(&label)?;
                // With none listed, the manager may be looking elsewhere.
                match there {
                    true => self.services.stop(&label)?,
                    false => self.services.can_list()?,
                }
                let _ = std::fs::remove_file(self.bridge_record());
                Ok(there)
            },
        )
    }

    /// Runs `work` as one audited command, with no other `app start` or
    /// `app stop` beside it. The state lock is held only to write the
    /// entry: the work waits for a program to stop and another to listen,
    /// longer than other commands wait for the lock.
    fn write_in_its_turn<T>(
        &self,
        by: &Actor,
        command: &str,
        label: &ServiceLabel,
        summary: impl FnOnce(&T) -> String,
        work: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let _turn = self.bridge_turn()?;
        let entry = {
            let lock = self.state.lock()?;
            let intent = Intent {
                by: by.clone(),
                command: command.to_owned(),
                target: Some(label.to_string()),
            };
            self.audit.begin(&lock, intent)?.into_entry()
        };
        let done = work();
        let outcome = match &done {
            Ok(value) => Outcome::ok(summary(value)),
            Err(e) => Outcome::failed(e.to_string()),
        };
        let closed = self.state.lock().map_err(Error::from).and_then(|lock| {
            self.audit
                .finish_entry(&lock, entry, outcome)
                .map_err(Error::from)
        });
        let value = done?;
        closed?;
        Ok(value)
    }

    fn bridge_turn(&self) -> Result<File> {
        let path = self.layout.run_dir().join("app-bridge.lock");
        let io = |source| LayoutError::Io {
            path: path.clone(),
            source,
        };
        std::fs::create_dir_all(self.layout.run_dir()).map_err(io)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(io)?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => Err(failed(
                "another `enclos app start` or `enclos app stop` is under way: try again once it has ended".into(),
            )),
            Err(TryLockError::Error(e)) => Err(io(e).into()),
        }
    }

    /// Where `app start` keeps what the installed bridge was started with.
    fn bridge_record(&self) -> PathBuf {
        self.layout.run_dir().join("app-bridge.json")
    }

    /// What the installed bridge was started with, when it is known.
    fn recorded_bridge(&self) -> Option<Listens> {
        let record = std::fs::read(self.bridge_record()).ok()?;
        serde_json::from_slice(&record).ok()
    }

    /// Not kept, it is only unknown to the next `app start`, which then
    /// cannot put this bridge back: no reason to fail one that listens.
    fn record_bridge(&self, listens: &Listens) {
        let path = self.bridge_record();
        let kept = serde_json::to_vec(listens)
            .map_err(std::io::Error::from)
            .and_then(|record| std::fs::write(&path, record));
        if kept.is_err() {
            let _ = std::fs::remove_file(&path);
        }
    }

    /// What follows from how this host runs services, for a person whose
    /// phone needs the bridge: on Linux, that it ends at the last logout
    /// unless lingering is on.
    pub fn bridge_notes(&self) -> Vec<String> {
        self.services
            .host_checks()
            .into_iter()
            .filter(|check| check.verdict != crate::host::Verdict::Fine)
            .map(|check| match check.fix {
                Some(fix) => format!("{}: {}; {fix}", check.what, check.found),
                None => format!("{}: {}", check.what, check.found),
            })
            .collect()
    }

    /// Whether the service runs and its port answers. The port was free
    /// before the service started, so what answers is the bridge.
    fn bridge_listens(&self, label: &ServiceLabel, port: u16) -> bool {
        TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), Duration::from_secs(1))
            .is_ok()
            && matches!(
                self.services.status(label),
                Ok(ServiceStatus::Running { .. })
            )
    }

    fn bridge_unit(&self, label: &ServiceLabel, listens: &Listens) -> Result<ServiceUnit> {
        let program = self
            .exe
            .clone()
            .ok_or_else(|| failed("cannot find the enclos program".into()))?;
        let (port, transport) = (listens.port.to_string(), listens.transport.as_str());
        // Every store: the bridge reads each agent's token from the one it
        // is in, those of agents added while it runs included.
        let stores = [StoreName::Keychain, StoreName::Libsecret, StoreName::File];
        Ok(ServiceUnit {
            label: label.clone(),
            program,
            args: ["app", "serve", "--port", &port, "--transport", transport]
                .map(Into::into)
                .to_vec(),
            log: self.bridge_log(),
            env: self
                .layout
                .env()
                .into_iter()
                .chain(self.secrets.service_env(&stores))
                // The person's, not the manager's short one: a request to
                // write in a folder of it is shown with a warning.
                .chain(
                    std::env::var("PATH")
                        .ok()
                        .map(|path| ("PATH".to_owned(), path)),
                )
                .collect(),
            stop_timeout: STOP_TIMEOUT,
            owner: Owner::Install,
        })
    }
}

fn failed(what: String) -> Error {
    Error::Session { what }
}

fn port_is_free(port: u16) -> bool {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
}

/// Whether `done` says so within `wait`, asked at least once.
fn within(wait: Duration, done: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + wait;
    loop {
        if done() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(LISTEN_POLL);
    }
}

/// Makes the log the user's alone before the service manager, which would
/// make it with its own mode, appends to it.
fn private_log(log: &std::path::Path) -> Result<()> {
    let io = |source| LayoutError::Io {
        path: log.to_owned(),
        source,
    };
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(log)
        .map_err(io)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(io)?;
    Ok(())
}
