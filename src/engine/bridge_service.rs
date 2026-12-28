//! The bridge as a service of the install (ADR 0042): `enclos app start`
//! installs it, so it runs now and at each login, and `enclos app stop`
//! removes it. It runs `enclos app serve`, as a person does in a terminal.

use std::fs::{File, OpenOptions, TryLockError};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::Engine;
use crate::error::{Error, Result};
use crate::file_lock::LockedFile;
use crate::layout::LayoutError;
use crate::lifecycle::stop::GRACE;
use crate::model::audit::{Actor, Intent, Outcome};
use crate::model::secret::StoreName;
use crate::service::{LABEL_PREFIX, Owner, ServiceLabel, ServiceStatus, ServiceUnit};

/// How long `app start` waits for the bridge to listen, which it does
/// before it reads the agents' tokens or asks its transport anything; and
/// four times that for it to be ready.
const LISTEN_WAIT: Duration = Duration::from_secs(30);
const LISTEN_POLL: Duration = Duration::from_millis(100);
/// How long the port of a bridge just stopped may take to be free.
const FREE_WAIT: Duration = Duration::from_secs(5);
/// How long a bridge's lock may look held after the bridge ended.
const LOCK_WAIT: Duration = Duration::from_millis(500);
/// How long the service manager waits for the bridge to end before it
/// kills it: it ends at once when told to, or once a session it waits for
/// has ended (`signals::end_when_free`), which it stops itself, TERM then
/// KILL with [`GRACE`] after each, and records.
pub(super) const STOP_TIMEOUT: Duration = Duration::from_secs(2 * GRACE.as_secs() + 20);

/// Where a bridge listens, and for which transport.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Listens {
    port: u16,
    transport: String,
}

/// How far a bridge is in its start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum Stage {
    Begun,
    Listening,
    Ready,
}

/// What a bridge says of itself in the file it holds locked.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Serving {
    pid: u32,
    stage: Stage,
    #[serde(flatten)]
    listens: Listens,
}

impl Serving {
    fn said(&self) -> String {
        format!(
            "a bridge of this install runs already, process {} on 127.0.0.1:{}",
            self.pid, self.listens.port
        )
    }
}

/// Why a bridge did not come to run.
struct NotRun {
    /// The service manager did not take it, so it may not be installed, or
    /// only in part.
    refused: bool,
    why: String,
}

/// This process's turn as the one that starts or stops the bridge, until
/// dropped. Let go by unlocking, not only by closing: a child forked while
/// the turn was held keeps a copy of the descriptor, and the lock outlives
/// the command until that child runs its own program.
#[derive(Debug)]
struct Turn(File);

impl Drop for Turn {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// This process's turn as the install's only bridge, until dropped. Let go
/// by unlocking, not only by closing, as [`Turn`] is.
#[derive(Debug)]
pub struct BridgeTurn {
    file: File,
    path: PathBuf,
    listens: Listens,
}

impl Drop for BridgeTurn {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl BridgeTurn {
    /// Says that the port is this bridge's.
    pub fn listening(&self) -> Result<()> {
        self.say(Stage::Listening)
    }

    /// Says that it has read what it needs, and serves from now on.
    pub fn ready(&self) -> Result<()> {
        self.say(Stage::Ready)
    }

    fn say(&self, stage: Stage) -> Result<()> {
        let serving = Serving {
            pid: std::process::id(),
            stage,
            listens: self.listens.clone(),
        };
        serde_json::to_vec(&serving)
            .map_err(std::io::Error::from)
            .and_then(|said| {
                self.file.set_len(0)?;
                self.file.write_all_at(&said, 0)
            })
            .map_err(|source| {
                LayoutError::Io {
                    path: self.path.clone(),
                    source,
                }
                .into()
            })
    }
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

    /// Whether the bridge is a service here, and whether it runs. An error,
    /// not [`BridgeService::NotInstalled`], when none is listed and the
    /// manager may be looking elsewhere: systemd's reads its own
    /// `XDG_CONFIG_HOME`, which can differ from this process's.
    pub fn bridge_service(&self) -> Result<BridgeService> {
        let label = self.bridge_label()?;
        if !self.bridge_installed(&label)? {
            self.services.can_list()?;
            return Ok(BridgeService::NotInstalled);
        }
        Ok(match self.services.status(&label)? {
            ServiceStatus::Running { pid } => BridgeService::Running { pid },
            ServiceStatus::Loaded | ServiceStatus::NotLoaded => BridgeService::NotRunning,
        })
    }

    /// Rejects port 0 for the bridge service: a background service needs a
    /// fixed port of its own rather than an ephemeral one.
    pub fn validate_bridge_port(port: u16) -> Result<()> {
        if port == 0 {
            return Err(failed(
                "the bridge needs a port of its own: give --port a number from 1 to 65535".into(),
            ));
        }
        Ok(())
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
        Self::validate_bridge_port(port)?;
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
        let service = match replaced.then(|| self.services.status(label)).transpose()? {
            Some(ServiceStatus::Running { pid }) => Some(pid),
            _ => None,
        };
        let serving = self.serving_bridge()?;
        if let Some(other) = serving.as_ref().filter(|s| Some(s.pid) != service) {
            return Err(failed(format!(
                "{}. Stop it with Ctrl-C there and try again. Nothing was changed",
                other.said()
            )));
        }
        // What runs says where it listens; else what it was started with.
        let before = match serving {
            Some(serving) => Some(serving.listens),
            None => replaced.then(|| self.recorded_bridge()).flatten(),
        };
        let its_own = service.is_some() && before.as_ref().is_some_and(|b| b.port == port);
        if !its_own && !port_is_free(port) {
            return Err(failed(format!(
                "something already listens on 127.0.0.1:{port}. If it is a bridge in a terminal (`enclos app serve`), stop it with Ctrl-C and try again; else give another --port. Nothing was changed"
            )));
        }
        private_log(&log)?;
        // Before anything is stopped: what is not kept could not be put back.
        self.record_bridge(asked)?;
        let failure = match replaced.then(|| self.services.stop(label)) {
            Some(Err(e)) => Some(NotRun {
                refused: true,
                why: format!("the one that ran could not be replaced: {e}"),
            }),
            _ if replaced && !within(FREE_WAIT, || port_is_free(port)) => Some(NotRun {
                refused: true,
                why: format!("something else listens on 127.0.0.1:{port}"),
            }),
            _ => self.run_bridge(&unit, port, wait).err(),
        };
        let Some(failure) = failure else {
            return Ok(BridgeStarted {
                label: label.clone(),
                replaced,
                log,
            });
        };
        let left = match (replaced, before.filter(|b| b != asked)) {
            (false, _) => {
                let _ = std::fs::remove_file(self.bridge_record());
                match self.services.stop(label) {
                    Ok(()) => "The service was removed".to_owned(),
                    Err(e) => {
                        format!("The service could not be removed ({e}): run `enclos app stop`")
                    }
                }
            }
            (true, Some(before)) => {
                let recorded = self.record_bridge(&before);
                let again = self.bridge_unit(label, &before)?;
                let left = match self.run_bridge(&again, before.port, wait) {
                    Ok(()) => format!(
                        "The bridge that ran before runs again, on 127.0.0.1:{}",
                        before.port
                    ),
                    Err(e) => format!(
                        "The bridge that ran before, on 127.0.0.1:{}, did not start again either: {}. {}",
                        before.port,
                        e.why,
                        self.leave_installed(&again, &e)
                    ),
                };
                match recorded {
                    Ok(()) => left,
                    Err(e) => format!("{left} ({e})"),
                }
            }
            (true, None) => self.leave_installed(&unit, &failure),
        };
        Err(failed(format!(
            "the bridge did not start: {}. {left}. What it said is in {}",
            failure.why,
            log.display()
        )))
    }

    /// Leaves `unit`, which did not run, for the service manager to try
    /// again: how that is said. One the manager refused, or that a stop
    /// failed halfway, may be there in part (a unit file not enabled, say),
    /// so it is installed again.
    fn leave_installed(&self, unit: &ServiceUnit, failure: &NotRun) -> String {
        let installed = match failure.refused {
            true => self.services.start(unit),
            false => Ok(()),
        };
        match installed {
            Ok(()) => "Its service is left installed and is tried again, at the latest at the next login; `enclos app stop` removes it".to_owned(),
            Err(e) => format!("The service manager did not take it again ({e}), so no bridge may start at the next login: run `enclos app start` again"),
        }
    }

    /// Starts `unit` and waits until the process the service manager runs
    /// for it says it is ready on `port`. That the port answers would not
    /// do: another program may have taken it meanwhile.
    fn run_bridge(
        &self,
        unit: &ServiceUnit,
        port: u16,
        wait: Duration,
    ) -> std::result::Result<(), NotRun> {
        let not = |why: String| NotRun {
            refused: false,
            why,
        };
        self.forget_serving();
        self.services.start(unit).map_err(|e| NotRun {
            refused: true,
            why: e.to_string(),
        })?;
        let begun = Instant::now();
        let mut seen = None;
        loop {
            if let Some(serving) = self.run_by(&unit.label, port) {
                if serving.stage == Stage::Ready {
                    return Ok(());
                }
                if seen.is_some_and(|pid| pid != serving.pid) {
                    return Err(not(
                        "it ended while it started, and was started again".into()
                    ));
                }
                seen = Some(serving.pid);
            }
            // One that listens may still read the agents' tokens, which can
            // run a program for each.
            let wait = match seen {
                Some(_) => wait * 4,
                None => wait,
            };
            if begun.elapsed() >= wait {
                let secs = wait.as_secs();
                return Err(not(match seen {
                    Some(_) => format!("it was not ready within {secs} s"),
                    None => format!("it did not listen on 127.0.0.1:{port} within {secs} s"),
                }));
            }
            std::thread::sleep(LISTEN_POLL);
        }
    }

    /// What the process the service manager runs as `label` says of itself,
    /// once it listens on `port`.
    fn run_by(&self, label: &ServiceLabel, port: u16) -> Option<Serving> {
        let serving = self.read_serving()?;
        let Ok(ServiceStatus::Running { pid }) = self.services.status(label) else {
            return None;
        };
        (serving.pid == pid && serving.listens.port == port && serving.stage != Stage::Begun)
            .then_some(serving)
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

    fn bridge_turn(&self) -> Result<Turn> {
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
            Ok(()) => Ok(Turn(file)),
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

    /// Whole or not at all, as the bridge put back after a failure is the
    /// one this names.
    fn record_bridge(&self, listens: &Listens) -> Result<()> {
        let path = self.bridge_record();
        let new = path.with_extension("json.new");
        serde_json::to_vec(listens)
            .map_err(std::io::Error::from)
            .and_then(|record| std::fs::write(&new, record))
            .and_then(|()| std::fs::rename(&new, &path))
            .map_err(|source| LayoutError::Io { path, source }.into())
    }

    /// The file a bridge holds locked for as long as it runs, as a service
    /// or in a terminal, and says in where it listens.
    fn serving_path(&self) -> PathBuf {
        self.layout.run_dir().join("app-bridge.serving")
    }

    fn read_serving(&self) -> Option<Serving> {
        serde_json::from_slice(&std::fs::read(self.serving_path()).ok()?).ok()
    }

    /// The bridge that runs now for this install, whoever started it.
    fn serving_bridge(&self) -> Result<Option<Serving>> {
        let path = self.serving_path();
        let io = |source| LayoutError::Io {
            path: path.clone(),
            source,
        };
        // Unlocked when dropped, not only closed: a child forked while this
        // looked would otherwise keep a new bridge from taking it.
        let file = match File::open(&path) {
            Ok(file) => LockedFile::new(file),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e).into()),
        };
        // A bridge holds it for as long as it runs. For an instant after one
        // ended, so may a program it was starting, or another thread of this
        // process is: a child holds its parent's open files until it runs
        // its own program.
        let mut held = None;
        let free = within(LOCK_WAIT, || match file.try_lock_shared() {
            Ok(()) => true,
            Err(TryLockError::WouldBlock) => false,
            Err(TryLockError::Error(e)) => {
                held = Some(e);
                true
            }
        });
        match (free, held) {
            (_, Some(e)) => Err(io(e).into()),
            (true, None) => Ok(None),
            (false, None) => self.read_serving().map(Some).ok_or_else(|| {
                failed("a bridge of this install is starting: try again in a moment".into())
            }),
        }
    }

    /// The process of the bridge's service, once that very process says it
    /// is ready: it opened its database, listens, and read its agents.
    pub(super) fn ready_bridge(&self) -> Result<u32> {
        let label = self.bridge_label()?;
        let ServiceStatus::Running { pid } = self.services.status(&label)? else {
            return Err(failed(format!("{label} does not run")));
        };
        match self.serving_bridge()? {
            Some(s) if s.pid == pid && s.stage == Stage::Ready => Ok(pid),
            _ => Err(failed(format!(
                "{label} runs, and has not said that it is ready"
            ))),
        }
    }

    /// What is said of a bridge that runs outside its service, if one does.
    pub(super) fn bridge_in_terminal(&self) -> Result<Option<String>> {
        let Some(serving) = self.serving_bridge()? else {
            return Ok(None);
        };
        let service = self.services.status(&self.bridge_label()?)?;
        let its_own = service == ServiceStatus::Running { pid: serving.pid };
        Ok((!its_own).then(|| serving.said()))
    }

    /// Clears what a bridge that ended said, which a new process with its ID
    /// would be taken to say. One that runs keeps it.
    fn forget_serving(&self) {
        if let Ok(file) = OpenOptions::new()
            .write(true)
            .open(self.serving_path())
            .map(LockedFile::new)
            && file.try_lock().is_ok()
        {
            let _ = file.set_len(0);
        }
    }

    /// Makes this process the install's bridge until it ends: an agent's
    /// channel plugin takes one bridge at a time (docs/protocol.md), so a
    /// second one would serve nobody.
    pub fn serve_alone(&self, port: u16, transport: &str) -> Result<BridgeTurn> {
        let path = self.serving_path();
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
        // Not refused at once: `app start` holds it for an instant as it
        // looks whether a bridge runs.
        let alone = within(Duration::from_secs(2), || file.try_lock().is_ok());
        if !alone {
            let who = self
                .read_serving()
                .map_or("another bridge of this install runs".into(), |s| s.said());
            return Err(failed(format!(
                "{who}. An install has one bridge: stop that one first, with `enclos app stop` for a service or Ctrl-C in its terminal"
            )));
        }
        let turn = BridgeTurn {
            file,
            path,
            listens: Listens {
                port,
                transport: transport.to_owned(),
            },
        };
        turn.say(Stage::Begun)?;
        Ok(turn)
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
fn within(wait: Duration, mut done: impl FnMut() -> bool) -> bool {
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
