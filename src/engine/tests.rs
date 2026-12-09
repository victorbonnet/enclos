use tempfile::TempDir;

use super::*;
use crate::backend::fake::FakeBackend;
use crate::error::{Error, HomeFound};
use crate::model::audit::AuditResult;

/// The shell `connect` runs when given no command, as a plan shows it.
fn default_shell() -> String {
    crate::backend::environment::shell_command()
        .iter()
        .map(|word| word.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ")
}

fn alice() -> Actor {
    Actor {
        user: "alice".into(),
        host: "mac".into(),
    }
}

fn engine_with(backends: Vec<Box<dyn Backend>>) -> (TempDir, Engine) {
    engine_under(backends, &Root::usual())
}

/// Where a test's enclos folder goes: `leaf`, in a new folder made in
/// `parent`; the lengths of the paths in it follow.
pub(super) struct Root {
    pub(super) parent: std::path::PathBuf,
    pub(super) leaf: String,
}

impl Root {
    /// `enclos`, in the system's temporary folder.
    pub(super) fn usual() -> Root {
        Root {
            parent: std::env::temp_dir(),
            leaf: "enclos".to_owned(),
        }
    }
}

/// [`engine_with`], enclos's folder at `root`.
fn engine_under(backends: Vec<Box<dyn Backend>>, root: &Root) -> (TempDir, Engine) {
    let dir = tempfile::tempdir_in(&root.parent).unwrap();
    let layout = Layout::at(dir.path().join(&root.leaf));
    (dir, engine_on(backends, layout))
}

/// An engine on `layout`, wherever it puts enclos's folder and `~`.
fn engine_on(backends: Vec<Box<dyn Backend>>, layout: Layout) -> Engine {
    let state = SqliteStateStore::new(
        layout.state_db(),
        layout.state_lock(),
        crate::state::Wait::Command,
    );
    let audit = JsonlAuditLog::new(layout.audit_log());
    Engine::new(layout, Box::new(state), Box::new(audit), backends)
        .with_downloader(Box::new(LocalFiles))
}

/// Copies a test's `file://` installer, which curl refuses, and leaves any
/// other URL to curl.
struct LocalFiles;

impl super::staging::Downloader for LocalFiles {
    fn download(
        &self,
        url: &str,
        to: &std::path::Path,
    ) -> std::result::Result<(), super::staging::DownloadFailed> {
        match url.strip_prefix("file://") {
            Some(from) => std::fs::copy(from, to)
                .map(|_| ())
                .map_err(|e| super::staging::DownloadFailed::NotRun(format!("{from}: {e}"))),
            None => super::staging::Curl.download(url, to),
        }
    }

    /// Tests never reach the network to look a release up: a test that
    /// wants an answer serves it from a file.
    fn lookup(
        &self,
        url: &str,
        to: &std::path::Path,
    ) -> std::result::Result<(), super::staging::DownloadFailed> {
        match url.strip_prefix("file://") {
            Some(_) => self.download(url, to),
            None => Err(super::staging::DownloadFailed::NotRun(
                "tests look nothing up on the network".into(),
            )),
        }
    }
}

fn engine() -> (TempDir, Engine) {
    engine_with(Vec::new())
}

fn done<T>(planned: Planned<T>) -> T {
    match planned {
        Planned::Done(value) => value,
        Planned::DryRun(plan) => panic!("expected a change, got the plan {plan:?}"),
    }
}

#[test]
fn init_creates_the_layout_and_a_finished_audit_entry() {
    let (_dir, engine) = engine();
    let report = done(engine.init(&alice(), Confirm::Ask).unwrap());
    assert_eq!(report.created, engine.layout.paths());
    assert_eq!(report.migration.from, 0);
    assert!(engine.layout.missing().is_empty());

    let entries = engine.audit(None).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].intent.command, "init");
    assert_eq!(entries[0].intent.by, alice());
    let finished = entries[0].finished.as_ref().unwrap();
    assert_eq!(finished.outcome.result, AuditResult::Ok);
    assert_eq!(finished.outcome.message, "created 8 paths");
}

#[test]
fn init_is_idempotent() {
    let (_dir, engine) = engine();
    done(engine.init(&alice(), Confirm::Ask).unwrap());
    let config = std::fs::read_to_string(engine.layout.config_file()).unwrap();

    let again = done(engine.init(&alice(), Confirm::Yes).unwrap());
    assert!(again.created.is_empty());
    assert!(!again.migration.changed());
    assert_eq!(again.summary(), "already initialized; nothing changed");
    let after = std::fs::read_to_string(engine.layout.config_file()).unwrap();
    assert_eq!(config, after);
    assert_eq!(engine.audit(None).unwrap().len(), 2);
    assert!(engine.verify_audit().unwrap().intact());
}

#[test]
fn dry_run_changes_nothing() {
    let (_dir, engine) = engine();
    let planned = engine.init(&alice(), Confirm::DryRun).unwrap();
    assert_eq!(
        planned,
        Planned::DryRun(Plan {
            create: engine.layout.paths(),
            ..Plan::default()
        })
    );
    assert!(!engine.layout.data().exists());
}

#[test]
fn init_records_the_first_available_backend() {
    let (_dir, engine) = engine_with(vec![
        Box::new(FakeBackend::unavailable(
            BackendKind::Libkrun,
            "no VM support",
        )),
        Box::new(FakeBackend::available(BackendKind::Seatbelt)),
    ]);
    let report = done(engine.init(&alice(), Confirm::Ask).unwrap());
    assert_eq!(report.default_backend, Some(BackendKind::Seatbelt));
    assert_eq!(
        report.unavailable,
        [crate::engine::Unavailable {
            backend: BackendKind::Libkrun,
            reason: "no VM support".to_owned(),
        }]
    );
    assert_eq!(report.config_backend, None);
    let config = std::fs::read_to_string(engine.layout.config_file()).unwrap();
    assert!(
        config.contains("default_backend = \"seatbelt\""),
        "{config}"
    );
}

/// The backend `sandbox create` takes when it names none: the one
/// `config.toml` names, whether this host runs it or not; where it names
/// none or is not there, the first available here; with none available,
/// this system's own, whose probe then refuses the create.
#[test]
fn the_default_backend_is_config_tomls_else_the_first_available_else_the_systems() {
    let (_dir, mut engine) = engine_with(vec![
        Box::new(FakeBackend::unavailable(BackendKind::Seatbelt, "not here")),
        Box::new(FakeBackend::available(BackendKind::Bubblewrap)),
    ]);
    // Not initialized: no config.toml.
    assert_eq!(engine.default_backend().unwrap(), BackendKind::Bubblewrap);
    done(engine.init(&alice(), Confirm::Yes).unwrap());
    assert_eq!(engine.default_backend().unwrap(), BackendKind::Bubblewrap);

    let named = crate::config::initial(Some(BackendKind::Seatbelt));
    std::fs::write(engine.layout.config_file(), named).unwrap();
    assert_eq!(engine.default_backend().unwrap(), BackendKind::Seatbelt);

    std::fs::write(engine.layout.config_file(), crate::config::initial(None)).unwrap();
    assert_eq!(engine.default_backend().unwrap(), BackendKind::Bubblewrap);
    engine.backends = vec![Box::new(FakeBackend::unavailable(
        BackendKind::Bubblewrap,
        "not here",
    ))];
    let system = match cfg!(target_os = "macos") {
        true => BackendKind::Seatbelt,
        false => BackendKind::Bubblewrap,
    };
    assert_eq!(engine.default_backend().unwrap(), system);

    std::fs::write(engine.layout.config_file(), "not = [toml").unwrap();
    let err = engine.default_backend().unwrap_err();
    assert!(
        matches!(err, crate::error::Error::DefaultBackend { .. }),
        "{err}"
    );
    assert_eq!(err.exit_code(), crate::error::exit::ERROR);
}

/// A `config.toml` written while no backend was available gets the one
/// available now, in place of init's own line for that; one changed by
/// hand is said to name none and left; one that does not parse is said, and
/// does not fail init.
#[test]
fn init_names_a_backend_in_a_config_written_while_none_was_available() {
    use crate::engine::ConfigBackend;
    let (_dir, mut engine) = engine_with(vec![Box::new(FakeBackend::unavailable(
        BackendKind::Seatbelt,
        "a bad setting",
    ))]);
    let report = done(engine.init(&alice(), Confirm::Yes).unwrap());
    assert_eq!(report.default_backend, None);
    assert_eq!(report.config_backend, None);
    let written = engine.layout.read_config().unwrap();
    engine.backends = vec![Box::new(FakeBackend::available(BackendKind::Seatbelt))];
    let report = done(engine.init(&alice(), Confirm::Yes).unwrap());
    assert_eq!(report.default_backend, Some(BackendKind::Seatbelt));
    assert!(report.unavailable.is_empty());
    assert_eq!(
        report.config_backend,
        Some(ConfigBackend::Written(BackendKind::Seatbelt))
    );
    assert_eq!(
        engine.layout.read_config().unwrap(),
        crate::config::initial(Some(BackendKind::Seatbelt))
    );
    assert_ne!(engine.layout.read_config().unwrap(), written);
    // Named now: nothing to say.
    let report = done(engine.init(&alice(), Confirm::Yes).unwrap());
    assert_eq!(report.config_backend, None);

    // Changed by hand: said, and left as it is.
    let mine = "# mine\nschema_version = 1\n";
    std::fs::write(engine.layout.config_file(), mine).unwrap();
    let report = done(engine.init(&alice(), Confirm::Yes).unwrap());
    assert_eq!(
        report.config_backend,
        Some(ConfigBackend::NotNamed(BackendKind::Seatbelt))
    );
    assert_eq!(engine.layout.read_config().unwrap(), mine);

    // Not TOML: said why, and init still succeeds.
    std::fs::write(engine.layout.config_file(), "not = [toml").unwrap();
    let report = done(engine.init(&alice(), Confirm::Yes).unwrap());
    let Some(ConfigBackend::Unchecked(why)) = &report.config_backend else {
        panic!("{report:?}");
    };
    assert!(why.contains("does not parse"), "{why}");
}

#[test]
fn a_failed_command_closes_its_audit_entry_as_failed() {
    let (_dir, engine) = engine();
    engine.layout.create_roots().unwrap();
    // A file where a folder must go makes init fail half-way.
    std::fs::write(engine.layout.data().join("runtimes"), "").unwrap();

    let err = engine.init(&alice(), Confirm::Ask).unwrap_err();
    assert!(matches!(err, Error::Layout(_)), "{err}");

    let entries = engine.audit(None).unwrap();
    let finished = entries[0].finished.as_ref().unwrap();
    assert_eq!(finished.outcome.result, AuditResult::Failed);
    assert!(finished.outcome.message.contains("runtimes"));
    assert!(engine.verify_audit().unwrap().unfinished.is_empty());
}

#[test]
fn reads_before_init_say_to_run_init() {
    let (_dir, engine) = engine();
    for err in [
        engine.audit(None).unwrap_err(),
        engine.verify_audit().unwrap_err(),
    ] {
        assert!(err.to_string().contains("enclos init"), "{err}");
        assert_eq!(err.exit_code(), 1);
    }
}

#[test]
fn audit_since_keeps_recent_entries() {
    let (_dir, engine) = engine();
    done(engine.init(&alice(), Confirm::Ask).unwrap());
    let recent = engine.audit(Some("1h".parse().unwrap())).unwrap();
    assert_eq!(recent.len(), 1);
}

#[test]
fn a_change_to_the_apps_devices_is_audited_or_not_made() {
    let (_dir, engine) = engine();
    // No audit log yet: the work does not run
    let mut ran = false;
    let refused = engine.app_access(
        &alice(),
        "app unpair",
        "d-1".into(),
        |_| String::new(),
        || {
            ran = true;
            Ok(())
        },
    );
    assert!(refused.is_err());
    assert!(!ran);
    done(engine.init(&alice(), Confirm::Ask).unwrap());
    engine
        .app_access(
            &alice(),
            "app pair",
            "Pixel".into(),
            |id: &String| format!("paired as {id}"),
            || Ok("d-1".to_owned()),
        )
        .unwrap();
    let failed = engine.app_access(
        &alice(),
        "app unpair",
        "d-2".into(),
        |_| String::new(),
        || {
            Err::<(), _>(Error::Session {
                what: "no paired device d-2".into(),
            })
        },
    );
    assert!(failed.is_err());
    let entries = engine.audit(None).unwrap();
    let app: Vec<_> = entries
        .iter()
        .filter(|e| e.intent.command.starts_with("app "))
        .map(|e| {
            let outcome = &e.finished.as_ref().unwrap().outcome;
            (
                e.intent.command.as_str(),
                e.intent.target.as_deref(),
                outcome.result,
                outcome.message.as_str(),
            )
        })
        .collect();
    assert_eq!(
        app,
        [
            ("app pair", Some("Pixel"), AuditResult::Ok, "paired as d-1"),
            (
                "app unpair",
                Some("d-2"),
                AuditResult::Failed,
                "no paired device d-2"
            ),
        ]
    );
}

mod approvals;
#[cfg(target_os = "linux")]
mod bubblewrap;
mod compile;
mod dashboard;
mod doctor;
mod exec;
mod history;
/// The runtime's own service, whose port the sandbox's sessions reach (ADR
/// 0028). The stand-in gateways are `perl`.
mod listener;
/// Ending what listens beyond loopback (ADR 0084). The stand-in members are
/// `perl`.
mod listening;
mod mobile_policy;
mod pause;
mod pending;
pub(crate) mod policy;
mod proxy_socket;
mod runtime;
mod sandbox;
mod secrets;
mod services;
mod state_check;
mod status;
mod unenforced;
