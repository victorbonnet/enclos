//! A sandbox's services under the service manager (ADR 0021).

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use super::*;
use crate::audit::{AuditError, AuditTicket};
use crate::engine::ServiceWait;
use crate::engine::listener::ServiceTimes;
use crate::engine::service::Unit;
use crate::lifecycle::marker::spawn_unmarked;
use crate::model::audit::{AuditEntry, AuditFilter, Intent, VerifyReport};
use crate::model::plan::Planned;
use crate::model::runtime::RuntimeKind;
use crate::model::sandbox::SandboxState;
use crate::model::session::SessionKind;
use crate::runtime::ServiceName;
use crate::service::fake::FakeServices;
use crate::service::{ServiceLabel, ServiceStatus};
use crate::state::{StateError, StateLock};

const GATEWAY: ServiceName = ServiceName::new("gateway");

pub(super) fn sandbox_with_services(
    runtime: Option<RuntimeKind>,
) -> (TempDir, Engine, Rc<FakeServices>, SandboxName) {
    sandbox_with_services_on(FakeBackend::available(BackendKind::Seatbelt), runtime)
}

/// [`sandbox_with_services`], on `backend`.
pub(super) fn sandbox_with_services_on(
    backend: FakeBackend,
    runtime: Option<RuntimeKind>,
) -> (TempDir, Engine, Rc<FakeServices>, SandboxName) {
    let fake = Rc::new(FakeServices::default());
    let kind = backend.kind();
    let (dir, engine) = engine_with(vec![Box::new(backend)]);
    let engine = engine.with_services(Box::new(Rc::clone(&fake)));
    done(engine.init(&alice(), Confirm::Yes).unwrap());
    let name: SandboxName = "home".parse().unwrap();
    let spec = crate::engine::SandboxSpec {
        name: name.clone(),
        backend: kind,
        template: "assistant".parse().unwrap(),
    };
    done(engine.create_sandbox(&alice(), spec, Confirm::Yes).unwrap());
    if runtime.is_some() {
        engine
            .write(
                &alice(),
                "test",
                None,
                |_| String::new(),
                |lock| {
                    let mut record = engine.state.get(&name)?.unwrap();
                    record.runtime = runtime;
                    engine.state.put(lock, &record)?;
                    Ok(())
                },
            )
            .unwrap();
    }
    (dir, engine, fake, name)
}

fn state_of(engine: &Engine, name: &SandboxName) -> SandboxState {
    engine.state.get(name).unwrap().unwrap().state
}

/// `connect`'s wait, in milliseconds rather than a minute.
const QUICK: ServiceTimes = ServiceTimes {
    start: Duration::from_millis(600),
    gone: Duration::from_millis(200),
    poll: Duration::from_millis(20),
};

/// A Hermes sandbox whose runtime's files are there.
pub(super) fn hermes_with_services() -> (TempDir, Engine, Rc<FakeServices>, SandboxName) {
    let (dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let home = engine.layout.sandbox_home(name.as_str());
    std::fs::create_dir_all(home.join(".hermes/hermes-agent")).unwrap();
    (dir, engine, fake, name)
}

fn wait_for_gateway(engine: &Engine, name: &SandboxName) -> (ServiceWait, Vec<String>) {
    wait_for_gateway_in(engine, name, None)
}

fn wait_for_gateway_in(
    engine: &Engine,
    name: &SandboxName,
    simulated: Option<&mut Duration>,
) -> (ServiceWait, Vec<String>) {
    let mut said = Vec::new();
    let waited = engine
        .start_listener_service_in(
            &alice(),
            name,
            &mut |what| said.push(what),
            QUICK,
            simulated,
        )
        .unwrap()
        .expect("a gateway to wait for");
    (waited, said)
}

fn dry_run(engine: &Engine, name: &SandboxName) -> Vec<String> {
    let planned = engine
        .connect(&alice(), name, Vec::new(), Confirm::DryRun)
        .unwrap();
    let Planned::DryRun(plan) = planned else {
        panic!("a dry run ran");
    };
    plan.changes
}

/// Nothing of the sandbox installed: `connect` installs its services,
/// says so before it waits, and gives up early when no gateway session
/// opens, connecting anyway (ADR 0028).
#[test]
fn connect_starts_the_services_when_none_are_installed() {
    let (_dir, engine, _fake, name) = hermes_with_services();
    let plan = dry_run(&engine, &name);
    assert!(
        plan.iter()
            .any(|c| c.starts_with("start the services of sandbox home")),
        "{plan:?}"
    );
    // The proxy is the services' to start.
    assert!(
        !plan.iter().any(|c| c.contains("start the proxy")),
        "{plan:?}"
    );

    let mut elapsed = Duration::ZERO;
    let (waited, said) = wait_for_gateway_in(&engine, &name, Some(&mut elapsed));
    assert_eq!(elapsed, QUICK.gone);
    assert!(elapsed < QUICK.start);
    assert!(waited.started, "{waited:?}");
    assert_eq!(waited.late.as_deref(), Some("the gateway is not running"));
    assert!(
        said[0].starts_with("starting the services of sandbox home"),
        "{said:?}"
    );
    assert!(said[0].contains("at each login until `enclos sandbox stop home`"));
    assert_eq!(
        said[1],
        "waiting for the gateway of sandbox home to listen…"
    );
    let started = labels_of(&engine.service_status(&name).unwrap());
    assert!(
        started.iter().any(|l| l.ends_with(".gateway")),
        "{started:?}"
    );
}

/// Installed already, the services are the service manager's to start
/// again: `connect` waits, and installs nothing, which would stop the
/// proxy open sessions use.
#[test]
fn connect_waits_for_installed_services_and_starts_nothing() {
    let (_dir, engine, fake, name) = hermes_with_services();
    engine.start_sandbox(&alice(), &name).unwrap();
    let installed = fake.started.borrow().len();
    let stopped = fake.stopped.borrow().len();
    assert_eq!(
        dry_run(&engine, &name),
        [
            "wait for the gateway of sandbox home to listen".to_owned(),
            format!("run `{}` in sandbox home under policy v1", default_shell())
        ]
    );
    let (waited, said) = wait_for_gateway(&engine, &name);
    assert!(!waited.started, "{waited:?}");
    assert_eq!(waited.late.as_deref(), Some("the gateway is not running"));
    assert_eq!(said, ["waiting for the gateway of sandbox home to listen…"]);
    assert_eq!(fake.started.borrow().len(), installed);
    assert_eq!(fake.stopped.borrow().len(), stopped);
}

/// A manager that reads another folder than this shell lists nothing here,
/// and its units keep running: `stop` says so rather than saying it stopped.
#[test]
fn stopping_a_running_sandbox_whose_manager_looks_elsewhere_fails() {
    let (_dir, engine, fake, name) = sandbox_with_services(None);
    engine.start_sandbox(&alice(), &name).unwrap();
    fake.started.borrow_mut().clear();
    *fake.refuse_list.borrow_mut() = true;
    let err = engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .err()
        .unwrap();
    assert!(err.to_string().contains("looks elsewhere"), "{err}");
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
}

#[test]
fn a_stopped_sandbox_with_nothing_installed_does_not_ask_the_manager() {
    let (_dir, engine, fake, name) = sandbox_with_services(None);
    *fake.refuse_list.borrow_mut() = true;
    assert!(engine.installed_labels(&name).unwrap().is_empty());
}

/// A limit no program could start under refuses the start before any
/// service is removed or installed.
#[cfg(target_os = "macos")]
#[test]
fn a_start_under_a_limit_no_program_could_run_under_installs_nothing() {
    let (_dir, engine, fake, name) = sandbox_with_services(None);
    let most = crate::backend::max_files_per_process().unwrap();
    if most >= 1 << 20 {
        return;
    }
    let before = engine.layout.read_policy(name.as_str()).unwrap();
    let after = format!("{before}\n[resources]\nopen_files = {}\n", most + 1);
    // Refused as the policy is stored.
    let err = engine
        .policy_edit(&alice(), &name, &before, &after, Confirm::Yes)
        .unwrap_err();
    assert!(
        err.exit_code() == 2 && err.to_string().contains("kern.maxfilesperproc"),
        "{err}"
    );
    // And at start, for one stored past that, as by another build or on
    // a host whose ceiling was higher.
    let id = engine.policy(&name).unwrap().snapshot.id;
    let conn = rusqlite::Connection::open(engine.layout.state_db()).unwrap();
    conn.execute(
        "UPDATE policy_snapshots SET policy = json_set(policy, '$.resources.open_files', ?1) WHERE id = ?2",
        rusqlite::params![(most + 1) as i64, id.0],
    )
    .unwrap();
    let err = engine.start_sandbox(&alice(), &name).unwrap_err();
    assert!(err.to_string().contains("kern.maxfilesperproc"), "{err}");
    assert!(fake.started.borrow().is_empty());
    assert!(fake.stopped.borrow().is_empty());
}

/// A sandbox started before its runtime was installed: its proxy
/// service and no gateway service.
fn only_the_proxy_installed() -> (TempDir, Engine, Rc<FakeServices>, SandboxName) {
    let (dir, engine, fake, name) = sandbox_with_services(None);
    engine.start_sandbox(&alice(), &name).unwrap();
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let mut record = engine.state.get(&name)?.unwrap();
                record.runtime = Some(RuntimeKind::Hermes);
                Ok(engine.state.put(lock, &record)?)
            },
        )
        .unwrap();
    let home = engine.layout.sandbox_home(name.as_str());
    std::fs::create_dir_all(home.join(".hermes/hermes-agent")).unwrap();
    let installed = labels_of(&engine.service_status(&name).unwrap());
    assert!(
        installed.iter().any(|l| l.ends_with(".proxy"))
            && !installed.iter().any(|l| l.ends_with(".gateway")),
        "{installed:?}"
    );
    (dir, engine, fake, name)
}

/// A sleep stands in for the proxy service's job, recorded as the
/// sandbox's running proxy; stopping the service ends it.
fn proxy_service_running(engine: &Engine, fake: &FakeServices, name: &SandboxName) {
    let label = engine.label(name, Unit::Proxy).unwrap();
    let job = spawn_unmarked(std::process::Command::new("/bin/sleep").arg("30")).unwrap();
    let root = crate::lifecycle::process::reference(job.id())
        .unwrap()
        .unwrap();
    fake.jobs.borrow_mut().push((label, job));
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let (version, snapshot) = engine.state.active_policy(name)?.unwrap();
                let session = crate::model::session::SessionRecord {
                    id: crate::model::session::SessionId(0),
                    sandbox: name.clone(),
                    kind: SessionKind::Proxy,
                    service: None,
                    version: version.version,
                    snapshot: snapshot.id,
                    compiled: None,
                    pgid: None,
                    root: root.clone(),
                    cgroup: None,
                    tracked: Vec::new(),
                    started_at: crate::model::now(),
                    ended_at: None,
                };
                Ok(engine.state.put_session(lock, &session)?)
            },
        )
        .unwrap();
}

/// Nothing would ever start the gateway of a sandbox with only its proxy
/// service, so `connect` starts the services, says beforehand that its
/// running proxy starts again and cuts the open sessions' connections,
/// and installs the gateway's service.
#[test]
fn connect_starts_the_services_when_only_the_proxy_is_installed() {
    let (_dir, engine, fake, name) = only_the_proxy_installed();
    proxy_service_running(&engine, &fake, &name);

    let plan = dry_run(&engine, &name);
    assert!(
        plan[0].starts_with("start the services of sandbox home"),
        "{plan:?}"
    );
    assert!(
        plan[1].contains("cuts the connections of its open sessions"),
        "{plan:?}"
    );
    let (waited, said) = wait_for_gateway(&engine, &name);
    assert!(waited.started, "{waited:?}");
    assert!(
        said[0].starts_with("starting the services of sandbox home")
            && said[0].contains("the connections of its open sessions are cut"),
        "{said:?}"
    );
    let proxy = engine.label(&name, Unit::Proxy).unwrap();
    assert!(fake.stopped.borrow().contains(&proxy));
    let installed = labels_of(&engine.service_status(&name).unwrap());
    assert!(
        installed.iter().any(|l| l.ends_with(".gateway")),
        "{installed:?}"
    );
    assert!(
        fake.started
            .borrow()
            .iter()
            .any(|u| u.label.as_str().ends_with(".gateway"))
    );
}

/// A start that fails before the proxy service is removed says nothing
/// of it: it is still there.
#[test]
fn a_failed_start_that_kept_the_proxy_service_does_not_say_it_is_gone() {
    let (_dir, engine, fake, name) = only_the_proxy_installed();
    *fake.refuse_stop.borrow_mut() = Some(".proxy".to_owned());
    let (waited, _) = wait_for_gateway(&engine, &name);
    assert!(!waited.started, "{waited:?}");
    let late = waited.late.unwrap();
    assert!(late.starts_with("its services could not start:"), "{late}");
    assert!(!late.contains("proxy service was removed"), "{late}");
    let installed = labels_of(&engine.service_status(&name).unwrap());
    assert!(
        installed.iter().any(|l| l.ends_with(".proxy")),
        "{installed:?}"
    );
}

/// A start that fails removes every service it replaced: the session is
/// told that the proxy service is gone too, and how to get it back.
#[test]
fn a_failed_start_says_the_proxy_service_it_replaced_is_gone() {
    let (_dir, engine, fake, name) = only_the_proxy_installed();
    *fake.refuse.borrow_mut() = Some(".gateway".to_owned());
    let (waited, _) = wait_for_gateway(&engine, &name);
    assert!(!waited.started, "{waited:?}");
    let late = waited.late.unwrap();
    assert!(late.starts_with("its services could not start:"), "{late}");
    assert!(
        late.contains("its proxy service was removed with them")
            && late.contains("`enclos sandbox start home`"),
        "{late}"
    );
    assert!(
        labels_of(&engine.service_status(&name).unwrap()).is_empty(),
        "the proxy service is still installed"
    );
}

/// A start that fails is no reason not to connect: it is said, and the
/// session goes ahead.
#[test]
fn a_failed_start_is_a_note_not_an_error() {
    let (_dir, engine, fake, name) = hermes_with_services();
    *fake.refuse.borrow_mut() = Some(".gateway".to_owned());
    let (waited, _) = wait_for_gateway(&engine, &name);
    assert!(!waited.started, "{waited:?}");
    let late = waited.late.unwrap();
    assert!(late.starts_with("its services could not start:"), "{late}");
    assert!(late.contains("refused"), "{late}");
}

#[test]
fn connect_starts_nothing_for_a_runtime_whose_files_are_gone() {
    // Recorded, but `.hermes/hermes-agent` is not in the home: its
    // gateway could not run, so nothing is started or waited for.
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let got = engine.start_listener_service_in(&alice(), &name, &mut |_| {}, QUICK, None);
    assert_eq!(got.unwrap(), None);
    assert!(fake.started.borrow().is_empty());
    assert!(
        !dry_run(&engine, &name)
            .iter()
            .any(|c| c.contains("gateway"))
    );
}

/// Whether the runtime is there cannot be told: nothing is started, and
/// the session is told why.
#[test]
fn connect_starts_nothing_when_the_runtimes_files_cannot_be_read() {
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let home = engine.layout.sandbox_home(name.as_str());
    std::fs::create_dir_all(home.join(".hermes")).unwrap();
    std::os::unix::fs::symlink("/tmp", home.join(".hermes/hermes-agent")).unwrap();
    let (waited, said) = wait_for_gateway(&engine, &name);
    assert!(!waited.started && said.is_empty(), "{waited:?} {said:?}");
    let late = waited.late.unwrap();
    assert!(
        late.starts_with("whether hermes is installed cannot be told"),
        "{late}"
    );
    assert!(fake.started.borrow().is_empty());
    let plan = dry_run(&engine, &name);
    assert!(
        plan[0].starts_with("leave the gateway of sandbox home as it is, since whether hermes"),
        "{plan:?}"
    );
}

fn labels_of(status: &[(ServiceLabel, ServiceStatus)]) -> Vec<String> {
    status.iter().map(|(l, _)| l.to_string()).collect()
}

/// A gateway whose session is open but which binds its listener only a
/// second later, as one still starting: a `connect` then waits for it,
/// and never starts the services again, which would stop it (ADR 0028).
#[test]
fn connect_waits_for_a_gateway_still_starting_and_starts_nothing() {
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let home = engine.layout.sandbox_home(name.as_str());
    std::fs::create_dir_all(home.join(".hermes/hermes-agent")).unwrap();
    let mut gateway = spawn_unmarked(std::process::Command::new("/usr/bin/perl").args([
        "-MSocket",
        "-e",
        &format!(
            "{}sleep 1; my $s = listener(INADDR_LOOPBACK); sleep 30",
            crate::test_ports::perl_listener()
        ),
    ]))
    .unwrap();
    let root = crate::lifecycle::process::reference_of_child(&gateway).unwrap();
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let record = engine.state.get(&name)?.unwrap();
                let session = SessionRecord {
                    id: crate::model::session::SessionId(0),
                    sandbox: name.clone(),
                    kind: SessionKind::Service,
                    service: Some(GATEWAY.as_str().to_owned()),
                    version: 1,
                    snapshot: engine.policy(&name)?.snapshot.id,
                    compiled: None,
                    root,
                    pgid: None,
                    cgroup: None,
                    tracked: Vec::new(),
                    started_at: crate::model::now(),
                    ended_at: None,
                };
                engine.state.start_session(lock, &session, &record)?;
                Ok(())
            },
        )
        .unwrap();
    let waited = engine.start_listener_service(&alice(), &name, &mut |_| {});
    let _ = gateway.kill();
    let _ = gateway.wait();
    let waited = waited.unwrap().expect("it listened only after the look");
    assert!(!waited.started, "{waited:?}");
    assert_eq!(waited.late, None);
    assert!(fake.started.borrow().is_empty());
    assert!(fake.stopped.borrow().is_empty());
}

#[test]
fn a_sandbox_without_a_runtime_starts_only_its_proxy() {
    let (_dir, engine, fake, name) = sandbox_with_services(None);
    let labels = engine.start_sandbox(&alice(), &name).unwrap().labels;
    assert_eq!(labels, [engine.label(&name, Unit::Proxy).unwrap()]);
    assert_eq!(engine.service_labels(&name).unwrap(), labels);
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
    let unit = &fake.started.borrow()[0];
    let args: Vec<_> = unit
        .args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(args[..4], ["proxy", "run", "home", "--record"]);
    let port = engine.show_sandbox(&name).unwrap().record.proxy_port;
    assert!(args.contains(&port.to_string()), "{args:?}");
    assert!(unit.env.iter().any(|(k, _)| k == "ENCLOS_HOME"));
    assert!(unit.log.ends_with("sandboxes/home/logs/proxy.log"));
    assert_eq!(unit.stop_timeout, crate::engine::service::STOP_TIMEOUT);
}

#[test]
fn hermes_adds_one_gateway_for_the_whole_sandbox_and_stop_removes_both() {
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let labels = engine.start_sandbox(&alice(), &name).unwrap().labels;
    let (proxy_label, gateway_label) = (
        engine.label(&name, Unit::Proxy).unwrap(),
        engine.label(&name, Unit::Runtime(GATEWAY)).unwrap(),
    );
    assert!(
        gateway_label.as_str().ends_with(".home.gateway"),
        "{gateway_label}"
    );
    assert_eq!(labels, [proxy_label.clone(), gateway_label.clone()]);
    assert_eq!(engine.service_labels(&name).unwrap(), labels);
    let gateway = fake.started.borrow()[1].clone();
    assert_eq!(
        gateway.args,
        ["launch", "home", "gateway"].map(std::ffi::OsString::from)
    );
    assert!(gateway.log.ends_with("sandboxes/home/logs/gateway.log"));
    assert_eq!(
        engine.service_status(&name).unwrap(),
        [
            (gateway_label.clone(), ServiceStatus::Loaded),
            (proxy_label.clone(), ServiceStatus::Loaded)
        ]
    );

    let Planned::DryRun(plan) = engine
        .stop_sandbox(&alice(), &name, Confirm::DryRun)
        .unwrap()
    else {
        panic!("a dry run stopped the sandbox");
    };
    assert!(
        plan.changes
            .contains(&format!("stop service {gateway_label}")),
        "{plan:?}"
    );
    assert_eq!(fake.started.borrow().len(), 2);
    let report = done(engine.stop_sandbox(&alice(), &name, Confirm::Yes).unwrap());
    assert_eq!(
        report.services,
        [gateway_label.clone(), proxy_label.clone()]
    );
    assert!(fake.started.borrow().is_empty());
    // The gateway first, so it never runs without its proxy.
    assert_eq!(*fake.stopped.borrow(), [gateway_label, proxy_label]);
    assert_eq!(state_of(&engine, &name), SandboxState::Stopped);
}

#[test]
fn services_run_with_the_layout_of_the_enclos_that_started_them() {
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    engine.start_sandbox(&alice(), &name).unwrap();
    for unit in fake.started.borrow().iter() {
        // That alone: never the comparison baseline (ADR 0006).
        assert_eq!(unit.env, engine.layout.env(), "{}", unit.label);
        assert!(
            unit.env
                .iter()
                .all(|(k, _)| k != crate::backend::seatbelt::BASELINE_VAR)
        );
    }
}

/// The keychain file `ENCLOS_KEYCHAIN` named reaches the services, which
/// read their secrets from it: their value, never.
#[test]
fn services_reach_the_keychain_of_the_enclos_that_started_them() {
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let engine = engine.with_secrets(Box::new(crate::secrets::keychain::Keychain::new(
        "enclos.test".into(),
        Some("/Users/alice/test.keychain-db".into()),
    )));
    engine.start_sandbox(&alice(), &name).unwrap();
    let mut expected = engine.layout.env();
    expected.push((
        "ENCLOS_KEYCHAIN".to_owned(),
        "/Users/alice/test.keychain-db".to_owned(),
    ));
    for unit in fake.started.borrow().iter() {
        assert_eq!(unit.env, expected, "{}", unit.label);
    }
}

#[test]
fn starting_again_replaces_the_services_and_a_failed_start_leaves_none() {
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let labels = engine.start_sandbox(&alice(), &name).unwrap().labels;
    engine.start_sandbox(&alice(), &name).unwrap();
    // The earlier ones were removed first, so their processes end.
    assert_eq!(
        *fake.stopped.borrow(),
        [labels[1].clone(), labels[0].clone()]
    );
    assert_eq!(fake.started.borrow().len(), 2);

    *fake.refuse.borrow_mut() = Some(".gateway".to_owned());
    let err = engine.start_sandbox(&alice(), &name).unwrap_err();
    assert!(matches!(err, Error::Service(_)), "{err:?}");
    assert!(err.to_string().contains("refused"), "{err}");
    assert!(
        fake.started.borrow().is_empty(),
        "the proxy stayed installed"
    );
    assert!(engine.service_status(&name).unwrap().is_empty());
    assert!(
        matches!(state_of(&engine, &name), SandboxState::Failed { ref reason } if reason.contains("refused")),
        "{:?}",
        state_of(&engine, &name)
    );
    assert!(
        engine
            .audit(None)
            .unwrap()
            .last()
            .unwrap()
            .finished
            .is_some()
    );

    // When the rollback fails too, both are said.
    *fake.refuse_stop.borrow_mut() = Some(".proxy".to_owned());
    let err = engine.start_sandbox(&alice(), &name).unwrap_err();
    let Error::CleanupFailed { error, left } = err else {
        panic!("{err:?}");
    };
    assert!(error.to_string().contains("refused"), "{error}");
    assert!(left.contains("would not stop"), "{left}");
}

/// The command, result and message of each audit entry from index
/// `from` on; panics on an entry left open or about another target.
fn entries_after(engine: &Engine, from: usize) -> Vec<(String, AuditResult, String)> {
    engine.audit(None).unwrap()[from..]
        .iter()
        .map(|e| {
            assert_eq!(e.intent.target.as_deref(), Some("home"), "{e:?}");
            let outcome = &e.finished.as_ref().expect("a closed entry").outcome;
            (
                e.intent.command.clone(),
                outcome.result,
                outcome.message.clone(),
            )
        })
        .collect()
}

/// The audit log, except that entries of the commands listed in
/// `refused` cannot be opened, as when the disk is full.
struct RefusingAudit {
    inner: JsonlAuditLog,
    refused: Rc<RefCell<Vec<&'static str>>>,
}

impl AuditLog for RefusingAudit {
    fn begin<'l>(
        &self,
        lock: &'l StateLock,
        intent: Intent,
    ) -> crate::audit::Result<AuditTicket<'l>> {
        if self.refused.borrow().contains(&intent.command.as_str()) {
            return Err(AuditError::Io {
                path: "audit.jsonl".into(),
                source: std::io::Error::other("disk full"),
            });
        }
        self.inner.begin(lock, intent)
    }

    fn finish(&self, ticket: AuditTicket<'_>, outcome: Outcome) -> crate::audit::Result<()> {
        self.inner.finish(ticket, outcome)
    }

    fn finish_entry(
        &self,
        lock: &StateLock,
        entry: u64,
        outcome: Outcome,
    ) -> crate::audit::Result<()> {
        self.inner.finish_entry(lock, entry, outcome)
    }

    fn entries(&self, filter: &AuditFilter) -> crate::audit::Result<Vec<AuditEntry>> {
        self.inner.entries(filter)
    }

    fn verify(&self) -> crate::audit::Result<VerifyReport> {
        self.inner.verify()
    }

    fn check(&self) -> crate::audit::Result<()> {
        self.inner.check()
    }
}

/// Gives the engine an audit log that refuses the commands in the list
/// returned, empty at first.
pub(super) fn refusing_audit(engine: &mut Engine) -> Rc<RefCell<Vec<&'static str>>> {
    let refused = Rc::default();
    engine.audit = Box::new(RefusingAudit {
        inner: JsonlAuditLog::new(engine.layout.audit_log()),
        refused: Rc::clone(&refused),
    });
    refused
}

#[test]
fn a_restart_and_a_stop_record_their_removals_in_order() {
    let (_dir, engine, _fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    engine.start_sandbox(&alice(), &name).unwrap();

    let from = engine.audit(None).unwrap().len();
    engine.start_sandbox(&alice(), &name).unwrap();
    assert_eq!(
        entries_after(&engine, from),
        [
            (
                "services remove".to_owned(),
                AuditResult::Ok,
                format!("removing {gateway}, {proxy} before sandbox start")
            ),
            (
                "services removed".to_owned(),
                AuditResult::Ok,
                format!("removed {gateway}, {proxy}")
            ),
            (
                "sandbox start".to_owned(),
                AuditResult::Ok,
                format!("{proxy}, {gateway}")
            ),
        ]
    );

    let from = engine.audit(None).unwrap().len();
    done(engine.stop_sandbox(&alice(), &name, Confirm::Yes).unwrap());
    assert_eq!(
        entries_after(&engine, from),
        [
            (
                "services remove".to_owned(),
                AuditResult::Ok,
                format!("removing {gateway}, {proxy} for sandbox stop")
            ),
            (
                "services removed".to_owned(),
                AuditResult::Ok,
                format!("removed {gateway}, {proxy}")
            ),
            (
                "sandbox stop".to_owned(),
                AuditResult::Ok,
                "removed 2 services, stopped 0 sessions".to_owned()
            ),
        ]
    );
    assert!(engine.verify_audit().unwrap().intact());
}

#[test]
fn a_stop_or_start_whose_first_entry_cannot_be_written_removes_nothing() {
    let (_dir, mut engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    engine.start_sandbox(&alice(), &name).unwrap();
    let from = engine.audit(None).unwrap().len();
    refusing_audit(&mut engine)
        .borrow_mut()
        .push("services remove");

    let err = engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .unwrap_err();
    assert!(matches!(err, Error::Audit(_)), "{err:?}");
    let err = engine.start_sandbox(&alice(), &name).unwrap_err();
    assert!(matches!(err, Error::Audit(_)), "{err:?}");
    assert_eq!(fake.started.borrow().len(), 2);
    assert!(fake.stopped.borrow().is_empty());
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
    assert_eq!(entries_after(&engine, from), []);
}

#[test]
fn a_stop_whose_removal_fails_part_way_records_what_was_removed_and_what_is_left() {
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    engine.start_sandbox(&alice(), &name).unwrap();
    let from = engine.audit(None).unwrap().len();

    *fake.refuse_stop.borrow_mut() = Some(".proxy".to_owned());
    let err = engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .unwrap_err();
    assert!(matches!(err, Error::Service(_)), "{err:?}");
    assert!(err.to_string().contains("would not stop"), "{err}");
    assert_eq!(
        entries_after(&engine, from),
        [
            (
                "services remove".to_owned(),
                AuditResult::Ok,
                format!("removing {gateway}, {proxy} for sandbox stop")
            ),
            (
                "services removed".to_owned(),
                AuditResult::Failed,
                format!(
                    "removed {gateway}; could not remove {proxy}: would not stop {proxy}; whether {proxy} is still installed is not known; not asked to stop: none"
                )
            ),
        ]
    );
    assert!(engine.verify_audit().unwrap().intact());
}

/// The gateway's stop is refused, so the proxy is asked no stop; meanwhile
/// another command removes the proxy. The removal's result says only that
/// no stop was asked of the proxy, never that it is still installed, which
/// the listing it read no longer shows.
#[test]
fn a_removal_that_fails_says_only_that_the_rest_was_asked_no_stop() {
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    engine.start_sandbox(&alice(), &name).unwrap();
    let from = engine.audit(None).unwrap().len();

    *fake.refuse_stop.borrow_mut() = Some(".gateway".to_owned());
    let (manager, theirs) = (std::rc::Rc::clone(&fake), proxy.clone());
    *fake.on_refused_stop.borrow_mut() = Some(Box::new(move |_| {
        manager.started.borrow_mut().retain(|u| u.label != theirs);
    }));
    let err = engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .unwrap_err();
    fake.on_refused_stop.borrow_mut().take();
    assert!(err.to_string().contains("would not stop"), "{err}");
    let entries = entries_after(&engine, from);
    assert_eq!(
        entries.last().unwrap(),
        &(
            "services removed".to_owned(),
            AuditResult::Failed,
            format!(
                "removed none; could not remove {gateway}: would not stop {gateway}; whether {gateway} is still installed is not known; not asked to stop: {proxy}"
            )
        ),
        "{entries:?}"
    );
    assert!(!entries.last().unwrap().2.contains("still installed:"));
    // Gone, by the other command; this removal asked it nothing.
    assert!(!engine.installed_labels(&name).unwrap().contains(&proxy));
    assert!(!fake.stopped.borrow().contains(&proxy));
}

#[test]
fn a_removal_that_fails_and_cannot_be_recorded_says_both() {
    let (_dir, mut engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    engine.start_sandbox(&alice(), &name).unwrap();
    let from = engine.audit(None).unwrap().len();
    refusing_audit(&mut engine)
        .borrow_mut()
        .push("services removed");

    *fake.refuse_stop.borrow_mut() = Some(".proxy".to_owned());
    let err = engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .unwrap_err();
    assert!(matches!(err, Error::Unrecorded { .. }), "{err:?}");
    let text = err.to_string();
    assert!(
        text.starts_with(&format!(
            "would not stop {proxy}, but the audit log could not record it: "
        )),
        "{text}"
    );
    assert!(text.contains("disk full"), "{text}");
    assert_eq!(
        entries_after(&engine, from),
        [(
            "services remove".to_owned(),
            AuditResult::Ok,
            format!("removing {gateway}, {proxy} for sandbox stop")
        )]
    );
    assert!(engine.verify_audit().unwrap().intact());
}

#[test]
fn a_failed_start_records_the_removal_that_undoes_it() {
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let proxy = engine.label(&name, Unit::Proxy).unwrap();
    let from = engine.audit(None).unwrap().len();

    // The proxy is installed, then the gateway is refused.
    *fake.refuse.borrow_mut() = Some(".gateway".to_owned());
    engine.start_sandbox(&alice(), &name).unwrap_err();
    let entries = entries_after(&engine, from);
    assert_eq!(entries.len(), 3, "{entries:?}");
    assert_eq!(entries[0].0, "sandbox start");
    assert_eq!(entries[0].1, AuditResult::Failed);
    assert_eq!(
        entries[1..],
        [
            (
                "services remove".to_owned(),
                AuditResult::Ok,
                format!("removing {proxy} after a failed sandbox start")
            ),
            (
                "services removed".to_owned(),
                AuditResult::Ok,
                format!("removed {proxy}")
            ),
        ]
    );

    // An undo that fails is recorded too.
    let from = engine.audit(None).unwrap().len();
    *fake.refuse_stop.borrow_mut() = Some(".proxy".to_owned());
    engine.start_sandbox(&alice(), &name).unwrap_err();
    let entries = entries_after(&engine, from);
    assert_eq!(entries.len(), 3, "{entries:?}");
    assert_eq!(entries[0].0, "sandbox start");
    assert_eq!(entries[0].1, AuditResult::Failed);
    assert_eq!(
        entries[1..],
        [
            (
                "services remove".to_owned(),
                AuditResult::Ok,
                format!("removing {proxy} after a failed sandbox start")
            ),
            (
                "services removed".to_owned(),
                AuditResult::Failed,
                format!(
                    "removed none; could not remove {proxy}: would not stop {proxy}; whether {proxy} is still installed is not known; not asked to stop: none"
                )
            ),
        ]
    );
    assert!(engine.verify_audit().unwrap().intact());
}

#[test]
fn a_failed_start_removes_what_it_installed_even_when_that_cannot_be_recorded() {
    let (_dir, mut engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let proxy = engine.label(&name, Unit::Proxy).unwrap();
    let refused = refusing_audit(&mut engine);
    *fake.refuse.borrow_mut() = Some(".gateway".to_owned());

    // Without its first entry, the second records the whole removal.
    refused.borrow_mut().push("services remove");
    let from = engine.audit(None).unwrap().len();
    let err = engine.start_sandbox(&alice(), &name).unwrap_err();
    assert!(matches!(err, Error::Service(_)), "{err:?}");
    assert!(
        fake.started.borrow().is_empty(),
        "the proxy stayed installed"
    );
    let entries = entries_after(&engine, from);
    assert_eq!(entries.len(), 2, "{entries:?}");
    assert_eq!(entries[0].0, "sandbox start");
    assert_eq!(entries[0].1, AuditResult::Failed);
    assert_eq!(
        entries[1],
        (
            "services removed".to_owned(),
            AuditResult::Ok,
            format!("removed {proxy}")
        )
    );

    // Without either, the error says the cleanup worked.
    refused.borrow_mut().push("services removed");
    let from = engine.audit(None).unwrap().len();
    let err = engine.start_sandbox(&alice(), &name).unwrap_err();
    let Error::CleanupUnrecorded { error, .. } = &err else {
        panic!("{err:?}");
    };
    assert!(matches!(**error, Error::Service(_)), "{error:?}");
    assert!(
        fake.started.borrow().is_empty(),
        "the proxy stayed installed"
    );
    let text = err.to_string();
    assert!(
        text.contains(&format!(
            "; cleaning up after it removed {proxy}, but the audit log could not record that: "
        )),
        "{text}"
    );
    assert!(!text.contains("failed too"), "{text}");
    let entries = entries_after(&engine, from);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].0, "sandbox start");
    assert!(engine.verify_audit().unwrap().intact());
}

#[test]
fn a_removal_whose_lock_then_times_out_leaves_the_entry_naming_it() {
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    engine.start_sandbox(&alice(), &name).unwrap();
    let from = engine.audit(None).unwrap().len();

    // Another command takes the lock while the services are removed,
    // and keeps it past the wait.
    let other = SqliteStateStore::new(
        engine.layout.state_db(),
        engine.layout.state_lock(),
        crate::state::Wait::Command,
    );
    let held = Rc::new(RefCell::new(None));
    let holder = Rc::clone(&held);
    *fake.on_stop.borrow_mut() = Some(Box::new(move |_: &ServiceLabel| {
        if holder.borrow().is_none() {
            *holder.borrow_mut() = Some(other.lock().unwrap());
        }
    }));
    let err = engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .unwrap_err();
    // Every service is gone; only the record of it is missing.
    let Error::Unrecorded { what, audit } = &err else {
        panic!("{err:?}");
    };
    assert_eq!(*what, format!("removed {gateway}, {proxy}"));
    assert!(
        matches!(**audit, Error::State(StateError::Locked { .. })),
        "{audit:?}"
    );
    assert!(fake.started.borrow().is_empty());
    held.borrow_mut().take();
    // `sandbox stop` never ran, so the record still says running.
    assert_eq!(state_of(&engine, &name), SandboxState::Running);

    assert_eq!(
        entries_after(&engine, from),
        [(
            "services remove".to_owned(),
            AuditResult::Ok,
            format!("removing {gateway}, {proxy} for sandbox stop")
        )]
    );
    assert!(engine.verify_audit().unwrap().intact());
}

#[test]
fn a_start_needs_the_service_manager_before_it_stops_anything() {
    let (_dir, engine, name) =
        super::policy::with_sandbox_on(FakeBackend::available(BackendKind::Seatbelt));
    let entries = engine.audit(None).unwrap().len();
    let err = engine.start_sandbox(&alice(), &name).unwrap_err();
    assert!(err.to_string().contains("no service manager"), "{err}");
    // Refused before the audited start, with nothing changed.
    assert_eq!(engine.audit(None).unwrap().len(), entries);
    assert_eq!(state_of(&engine, &name), SandboxState::Created);
}

#[test]
fn a_damaged_audit_log_refuses_start_and_stop_before_they_remove_services() {
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    engine.start_sandbox(&alice(), &name).unwrap();
    let path = engine.layout.audit_log();
    let text = std::fs::read_to_string(&path).unwrap();
    let damaged = text.replacen("\"init\"", "\"edited\"", 1);
    assert_ne!(damaged, text);
    std::fs::write(&path, &damaged).unwrap();

    let err = engine.start_sandbox(&alice(), &name).unwrap_err();
    assert!(err.to_string().contains("is damaged"), "{err}");
    let err = engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .unwrap_err();
    assert!(err.to_string().contains("is damaged"), "{err}");
    // Nothing was removed, so the sandbox keeps running.
    assert_eq!(fake.started.borrow().len(), 2);
    assert!(fake.stopped.borrow().is_empty());
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), damaged);
}

#[test]
fn a_sandbox_with_services_installed_is_not_removed() {
    let (_dir, engine, fake, name) = sandbox_with_services(None);
    engine.start_sandbox(&alice(), &name).unwrap();
    // Installed, though no proxy session was ever recorded: the proxy
    // could not take its port, and the service manager keeps restarting
    // it.
    assert!(engine.state.sessions(&name, true).unwrap().is_empty());
    let err = engine
        .remove_sandbox(&alice(), &name, false, Confirm::Yes)
        .unwrap_err();
    assert!(matches!(err, Error::SandboxHasServices { .. }), "{err}");
    assert!(
        err.to_string().contains("enclos sandbox stop home"),
        "{err}"
    );
    assert_eq!(fake.started.borrow().len(), 1);

    done(engine.stop_sandbox(&alice(), &name, Confirm::Yes).unwrap());
    done(
        engine
            .remove_sandbox(&alice(), &name, false, Confirm::Yes)
            .unwrap(),
    );
}

#[test]
fn stop_removes_every_service_under_the_sandbox_prefix_the_proxy_last() {
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let labels = engine.start_sandbox(&alice(), &name).unwrap().labels;
    let prefix = labels[0].as_str().strip_suffix("proxy").unwrap().to_owned();
    // Left by a runtime that no longer declares it, and by hand.
    fake.seed(&format!("{prefix}old-mail"));
    fake.seed(&format!("{prefix}archive"));
    fake.seed(&format!("{prefix}x.other"));
    // Another sandbox's, which shares the start of the prefix.
    let homework = format!("{}homework.proxy", prefix.strip_suffix("home.").unwrap());
    fake.seed(&homework);
    assert_eq!(
        labels_of(&engine.service_status(&name).unwrap()),
        [
            format!("{prefix}archive"),
            format!("{prefix}gateway"),
            format!("{prefix}old-mail"),
            format!("{prefix}x.other"),
            format!("{prefix}proxy"),
        ]
    );
    fake.stopped.borrow_mut().clear();
    done(engine.stop_sandbox(&alice(), &name, Confirm::Yes).unwrap());
    let stopped: Vec<String> = fake
        .stopped
        .borrow()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        stopped,
        [
            format!("{prefix}archive"),
            format!("{prefix}gateway"),
            format!("{prefix}old-mail"),
            format!("{prefix}x.other"),
            format!("{prefix}proxy"),
        ]
    );
    let left: Vec<String> = fake
        .started
        .borrow()
        .iter()
        .map(|u| u.label.to_string())
        .collect();
    assert_eq!(left, [homework]);
    assert!(engine.service_status(&name).unwrap().is_empty());
}

#[test]
fn every_spelling_of_the_enclos_folder_names_the_same_services() {
    let (dir, engine, fake, name) = sandbox_with_services(None);
    engine.start_sandbox(&alice(), &name).unwrap();
    let proxy = engine.label(&name, Unit::Proxy).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(dir.path().join("enclos"), &link).unwrap();
    let other = |alias: PathBuf| {
        let layout = Layout::at(alias);
        let state = SqliteStateStore::new(
            layout.state_db(),
            layout.state_lock(),
            crate::state::Wait::Command,
        );
        let audit = JsonlAuditLog::new(layout.audit_log());
        Engine::new(layout, Box::new(state), Box::new(audit), Vec::new())
            .with_services(Box::new(Rc::clone(&fake)))
    };
    for alias in [dir.path().join("enclos/."), link] {
        let other = other(alias);
        assert_eq!(other.label(&name, Unit::Proxy).unwrap(), proxy);
        assert_eq!(
            labels_of(&other.service_status(&name).unwrap()),
            [proxy.to_string()]
        );
    }
    // Stopped through another spelling, nothing stays installed.
    done(
        other(dir.path().join("enclos/."))
            .stop_sandbox(&alice(), &name, Confirm::Yes)
            .unwrap(),
    );
    assert!(fake.started.borrow().is_empty());
}

#[test]
fn two_installs_never_share_a_service_label() {
    let (_one, first, _, name) = sandbox_with_services(None);
    let (_two, second, _, _) = sandbox_with_services(None);
    let (a, b) = (
        first.label(&name, Unit::Proxy).unwrap(),
        second.label(&name, Unit::Proxy).unwrap(),
    );
    assert_ne!(a, b);
    assert!(
        a.as_str().starts_with("enclos.") && a.as_str().ends_with(".home.proxy"),
        "{a}"
    );
    assert_eq!(a.as_str().len(), "enclos.12345678.home.proxy".len());
}

#[test]
fn a_service_the_runtime_does_not_declare_is_refused() {
    let (_dir, engine, _, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let ended = std::sync::atomic::AtomicBool::new(false);
    let err = engine
        .launch_until(&alice(), &name, "mail", &ended)
        .unwrap_err();
    assert!(
        err.to_string().contains("no background service named mail"),
        "{err}"
    );
}

#[test]
fn a_launch_told_to_end_before_its_proxy_runs_starts_nothing() {
    let (_dir, engine, _, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let entries = engine.audit(None).unwrap().len();
    let ended = std::sync::atomic::AtomicBool::new(true);
    let err = engine
        .launch_until(&alice(), &name, "gateway", &ended)
        .unwrap_err();
    assert!(err.to_string().contains("told to end before"), "{err}");
    assert!(engine.state.sessions(&name, true).unwrap().is_empty());
    assert_eq!(engine.audit(None).unwrap().len(), entries);
}

/// A `launch` waits for the state lock longer than a command does, as the
/// proxy recording itself does, and still ends as soon as it is told to.
#[test]
fn a_launch_told_to_end_while_it_waits_for_the_lock_starts_nothing() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let (_dir, engine, _, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    stand_in_proxy(&engine, &name);
    let entries = engine.audit(None).unwrap().len();
    let held = engine.state.lock().unwrap();
    let ended = Arc::new(AtomicBool::new(false));
    let teller = {
        let ended = Arc::clone(&ended);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            ended.store(true, Ordering::Relaxed);
        })
    };
    let started = std::time::Instant::now();
    let err = engine
        .launch_until(&alice(), &name, "gateway", &ended)
        .unwrap_err();
    teller.join().unwrap();
    drop(held);
    assert!(err.to_string().contains("told to end before"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(5), "{err}");
    let sessions = engine.state.sessions(&name, true).unwrap();
    assert!(sessions.iter().all(|s| s.kind == SessionKind::Proxy));
    assert_eq!(engine.audit(None).unwrap().len(), entries);
}

#[test]
fn the_proxy_is_started_once_a_live_proxy_session_is_recorded() {
    let (_dir, engine, _, name) = sandbox_with_services(None);
    assert!(
        !engine
            .proxy_started(&name, Duration::from_millis(50))
            .unwrap()
    );
    stand_in_proxy(&engine, &name);
    assert!(engine.proxy_started(&name, Duration::ZERO).unwrap());
    let err = engine
        .proxy_started(&"nope".parse().unwrap(), Duration::ZERO)
        .unwrap_err();
    assert!(matches!(err, Error::NoSuchSandbox { .. }), "{err}");
}

/// Records this process as the sandbox's proxy, which it stands in for.
fn stand_in_proxy(engine: &Engine, name: &SandboxName) {
    let me = std::process::id();
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let (version, snapshot) = engine.state.active_policy(name)?.unwrap();
                let session = crate::model::session::SessionRecord {
                    id: crate::model::session::SessionId(0),
                    sandbox: name.clone(),
                    kind: SessionKind::Proxy,
                    service: None,
                    version: version.version,
                    snapshot: snapshot.id,
                    compiled: None,
                    pgid: None,
                    root: crate::lifecycle::process::reference(me)?.unwrap(),
                    cgroup: None,
                    tracked: Vec::new(),
                    started_at: crate::model::now(),
                    ended_at: None,
                };
                engine.state.put_session(lock, &session)?;
                Ok(())
            },
        )
        .unwrap();
}

#[test]
fn a_stop_counts_the_session_of_a_service_it_removed_as_stopped_not_gone() {
    let (_dir, engine, fake, name) = sandbox_with_services(None);
    let label = engine.label(&name, Unit::Proxy).unwrap();
    fake.seed(label.as_str());
    // A sleep stands in for the proxy service's job, which ends when its
    // service is removed, before the stop looks at the sessions.
    let job = spawn_unmarked(std::process::Command::new("/bin/sleep").arg("30")).unwrap();
    let root = crate::lifecycle::process::reference(job.id())
        .unwrap()
        .unwrap();
    fake.jobs.borrow_mut().push((label.clone(), job));
    let id = engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let (version, snapshot) = engine.state.active_policy(&name)?.unwrap();
                let session = crate::model::session::SessionRecord {
                    id: crate::model::session::SessionId(0),
                    sandbox: name.clone(),
                    kind: SessionKind::Proxy,
                    service: None,
                    version: version.version,
                    snapshot: snapshot.id,
                    compiled: None,
                    pgid: None,
                    root: root.clone(),
                    cgroup: None,
                    tracked: Vec::new(),
                    started_at: crate::model::now(),
                    ended_at: None,
                };
                Ok(engine.state.put_session(lock, &session)?)
            },
        )
        .unwrap();

    let Planned::DryRun(plan) = engine
        .stop_sandbox(&alice(), &name, Confirm::DryRun)
        .unwrap()
    else {
        panic!("a dry run stopped the sandbox");
    };
    assert!(
        plan.changes
            .contains(&format!("stop session {id} (proxy, 1 process)")),
        "{plan:?}"
    );
    let report = done(engine.stop_sandbox(&alice(), &name, Confirm::Yes).unwrap());
    assert!(fake.jobs.borrow().is_empty());
    assert_eq!(report.services, [label]);
    assert_eq!(report.stopped, [id]);
    assert!(report.gone.is_empty() && report.survivors.is_empty());
    let entries = engine.audit(None).unwrap();
    let finished = entries.last().unwrap().finished.as_ref().unwrap();
    assert_eq!(
        finished.outcome.message,
        "removed 1 service, stopped 1 session"
    );
    assert_eq!(state_of(&engine, &name), SandboxState::Stopped);
}

#[test]
fn a_launch_that_fails_marks_the_sandbox_failed_in_its_audited_write() {
    use super::sandbox::{assert_failed_by, without_backend};
    let (_dir, engine, _, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    stand_in_proxy(&engine, &name);
    let ended = std::sync::atomic::AtomicBool::new(false);
    let err = without_backend(&engine)
        .launch_until(&alice(), &name, GATEWAY.as_str(), &ended)
        .unwrap_err();
    assert!(matches!(err, Error::BackendUnavailable { .. }), "{err}");
    assert_failed_by(&engine, &name, "launch");
}

#[test]
fn the_logs_are_the_log_files_of_the_sandbox_the_proxy_first() {
    let (_dir, engine, _, name) = sandbox_with_services(None);
    let err = engine.log_files(&"nope".parse().unwrap()).unwrap_err();
    assert!(matches!(err, Error::NoSuchSandbox { .. }), "{err}");
    assert!(engine.log_files(&name).unwrap().is_empty());
    let logs = engine.layout.sandbox_dir("home").join("logs");
    std::fs::create_dir_all(&logs).unwrap();
    for file in [
        "gateway.log",
        "proxy.log",
        "mail.log",
        "proxy.log.1",
        "notes",
    ] {
        std::fs::write(logs.join(file), "").unwrap();
    }
    let files: Vec<String> = engine
        .log_files(&name)
        .unwrap()
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files, ["proxy.log", "gateway.log", "mail.log"]);
}

#[test]
fn a_start_while_the_services_are_removed_leaves_the_sandbox_running_not_stopped() {
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    engine.start_sandbox(&alice(), &name).unwrap();
    // Once the proxy, removed last, is gone, and before `sandbox stop`
    // takes the lock, a start installs the services again.
    let services = Rc::clone(&fake);
    let (removed, again) = (proxy.clone(), gateway.as_str().to_owned());
    *fake.on_stop.borrow_mut() = Some(Box::new(move |label: &ServiceLabel| {
        if *label == removed {
            services.seed(&again);
        }
    }));
    let err = engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .unwrap_err();
    assert!(matches!(err, Error::StartedWhileStopping { .. }), "{err:?}");
    fake.on_stop.borrow_mut().take();
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
    assert!(engine.has_services(&name).unwrap());
    // Stopped again, it stops.
    done(engine.stop_sandbox(&alice(), &name, Confirm::Yes).unwrap());
    assert_eq!(state_of(&engine, &name), SandboxState::Stopped);
    assert!(engine.verify_audit().unwrap().intact());
}

/// A Hermes sandbox on a backend whose sessions join a namespace holder,
/// `holder`, a stand-in that answers when told to: started, then as a
/// failed step 6 of `runtime update` that removed its namespace holder
/// leaves it, none answering. Its namespace holder's label, and the
/// record's state as a put-back is given it.
fn holder_removed(
    holder: &crate::backend::fake::FakeHolder,
) -> (
    TempDir,
    Engine,
    Rc<FakeServices>,
    SandboxName,
    ServiceLabel,
    SandboxState,
) {
    let backend =
        FakeBackend::available(BackendKind::Bubblewrap).with_namespace_holder(holder.clone());
    let (dir, engine, fake, name) = sandbox_with_services_on(backend, Some(RuntimeKind::Hermes));
    engine.start_sandbox(&alice(), &name).unwrap();
    let label = engine.label(&name, Unit::Holder).unwrap();
    assert!(fake.started.borrow().iter().any(|u| u.label == label));
    fake.started.borrow_mut().retain(|u| u.label != label);
    fake.stopped.borrow_mut().clear();
    let state = state_of(&engine, &name);
    (dir, engine, fake, name, label, state)
}

/// The units of `label` installed now.
fn units_of(fake: &FakeServices, label: &ServiceLabel) -> Vec<crate::service::ServiceUnit> {
    let started = fake.started.borrow();
    started
        .iter()
        .filter(|u| u.label == *label)
        .cloned()
        .collect()
}

/// A session's `ensure_holder` holds the holder turn between its look,
/// which found no namespace holder, and its install, when a put-back after
/// a failed step 6 is to install one (ADR 0039). The put-back cannot take
/// the turn, so it installs none, removes none and asks the manager nothing
/// of it: the session's install is the one there, never replaced. The
/// gateway is put back all the same, and the namespace holder is said not
/// installed, the sandbox recorded failed.
#[test]
fn a_put_back_leaves_the_namespace_holder_to_a_session_in_its_turn() {
    use crate::backend::fake::FakeHolder;
    use crate::engine::service::{PutBackPlan, PutBackStart};
    let stand_in = FakeHolder::default();
    let (_dir, engine, fake, name, holder, state) = holder_removed(&stand_in);
    let gateway = engine.label(&name, Unit::Runtime(GATEWAY)).unwrap();
    fake.started.borrow_mut().retain(|u| u.label != gateway);
    let turn = engine
        .holder_turn(&name, false)
        .unwrap()
        .expect("no other command holds the turn");
    let absent = [holder.clone(), gateway.clone()];
    let plan = PutBackPlan {
        absent: &absent,
        replace: None,
        unsure: None,
        state: &state,
    };
    let put = engine.put_back_services(&alice(), &name, &plan).unwrap();
    // Nothing of it was asked of the manager while the session held it.
    assert!(units_of(&fake, &holder).is_empty());
    assert!(!fake.stopped.borrow().contains(&holder));
    // The session then installs its own, and gives the turn up.
    fake.seed(holder.as_str());
    drop(turn);
    let PutBackStart::Installed {
        started,
        meanwhile,
        failed,
        ..
    } = put
    else {
        panic!("{put:?}");
    };
    assert_eq!(started.labels, std::slice::from_ref(&gateway));
    assert!(meanwhile.is_empty(), "{meanwhile:?}");
    let [declined] = failed.as_slice() else {
        panic!("{failed:?}");
    };
    assert_eq!(declined.label, holder);
    assert!(!declined.asked);
    assert!(
        declined
            .why
            .contains("was making sure of its namespace holder at the same time"),
        "{declined:?}"
    );
    let [theirs] = units_of(&fake, &holder).try_into().unwrap();
    assert!(theirs.args.is_empty(), "replaced: {theirs:?}");
    assert!(matches!(
        state_of(&engine, &name),
        SandboxState::Failed { reason } if reason.contains(&format!("did not install {holder} ("))
    ));
}

/// A session's `ensure_holder` that installed the namespace holder before
/// the put-back took the state lock: the put-back finds it installed and
/// leaves it as it is, never replaced, as that would split the sandbox
/// (ADR 0039).
#[test]
fn a_put_back_after_a_session_installed_the_namespace_holder_keeps_it() {
    use crate::backend::fake::FakeHolder;
    use crate::engine::service::{PutBackPlan, PutBackStart};
    let stand_in = FakeHolder::default();
    let (_dir, engine, fake, name, holder, state) = holder_removed(&stand_in);
    // Its holder answers once the manager starts it.
    let (answers, theirs) = (Rc::clone(&stand_in.answers), holder.clone());
    *fake.on_start.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
        if *l == theirs {
            answers.set(true);
        }
    }));
    let record = engine.record(&name).unwrap();
    let ((), said) = crate::notes::heard(|| engine.ensure_holder(&record).unwrap());
    fake.on_start.borrow_mut().take();
    assert!(
        said.iter()
            .any(|s| s.contains("starting the namespace holder")),
        "{said:?}"
    );
    let [sessions] = units_of(&fake, &holder).try_into().unwrap();
    // Not answering when the put-back looks, as one the manager is
    // starting again: an answering one is kept before it looks at all.
    stand_in.answers.set(false);

    let absent = [holder.clone()];
    let plan = PutBackPlan {
        absent: &absent,
        replace: None,
        unsure: None,
        state: &state,
    };
    let put = engine.put_back_services(&alice(), &name, &plan).unwrap();
    let PutBackStart::Installed {
        started,
        meanwhile,
        failed,
        ..
    } = put
    else {
        panic!("{put:?}");
    };
    assert!(started.labels.is_empty(), "{started:?}");
    assert_eq!(meanwhile, std::slice::from_ref(&holder));
    assert!(failed.is_empty(), "{failed:?}");
    assert_eq!(units_of(&fake, &holder), [sessions]);
    assert!(!fake.stopped.borrow().contains(&holder));
}

/// The put-back installs the namespace holder first, holding the holder
/// turn through the install: a session's `ensure_holder` then could not
/// take it, and would wait. Once it has it, the session finds the put-back's
/// installed, installs none, and waits for it to answer: one namespace
/// holder, never replaced (ADR 0039).
#[test]
fn a_session_after_a_put_back_installed_the_namespace_holder_keeps_it() {
    use crate::backend::fake::FakeHolder;
    use crate::engine::service::{PutBackPlan, PutBackStart};
    use std::cell::Cell;
    let stand_in = FakeHolder::default();
    let (_dir, engine, fake, name, holder, state) = holder_removed(&stand_in);
    let path = engine.layout.run_dir().join(format!("{name}.holder.lock"));
    let taken = Rc::new(Cell::new(None));
    let (seen, theirs) = (Rc::clone(&taken), holder.clone());
    *fake.on_start.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
        if *l == theirs {
            let other = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            let refused = matches!(other.try_lock(), Err(std::fs::TryLockError::WouldBlock));
            seen.set(Some(refused));
        }
    }));
    let absent = [holder.clone()];
    let plan = PutBackPlan {
        absent: &absent,
        replace: None,
        unsure: None,
        state: &state,
    };
    let put = engine.put_back_services(&alice(), &name, &plan).unwrap();
    fake.on_start.borrow_mut().take();
    assert_eq!(
        taken.get(),
        Some(true),
        "the turn was free during the install"
    );
    let PutBackStart::Installed {
        started, failed, ..
    } = put
    else {
        panic!("{put:?}");
    };
    assert_eq!(started.labels, std::slice::from_ref(&holder));
    assert!(failed.is_empty(), "{failed:?}");
    let [ours] = units_of(&fake, &holder).try_into().unwrap();
    assert_eq!(ours.args, ["holder", "run", "home"]);

    // The session: not answering yet, it is installed, so the session
    // installs none; it answers as the session looks.
    let answers = Rc::clone(&stand_in.answers);
    *fake.on_installed.borrow_mut() = Some(Box::new(move || answers.set(true)));
    let record = engine.record(&name).unwrap();
    let ((), said) = crate::notes::heard(|| engine.ensure_holder(&record).unwrap());
    fake.on_installed.borrow_mut().take();
    assert!(
        !said
            .iter()
            .any(|s| s.contains("starting the namespace holder")),
        "{said:?}"
    );
    assert_eq!(units_of(&fake, &holder), [ours]);
    assert!(!fake.stopped.borrow().contains(&holder));
}

/// A session's `ensure_holder` that finds no namespace holder answering
/// waits for the holder turn, held here by another command, before it
/// looks whether one is installed and installs one.
#[test]
fn a_session_waits_for_the_holder_turn_before_it_installs() {
    use crate::backend::fake::FakeHolder;
    let stand_in = FakeHolder::default();
    let (_dir, engine, fake, name, holder, _) = holder_removed(&stand_in);
    let run = engine.layout.run_dir();
    std::fs::create_dir_all(&run).unwrap();
    let path = run.join(format!("{name}.holder.lock"));
    let (held, released) = (
        std::sync::mpsc::channel(),
        std::sync::mpsc::channel::<std::time::Instant>(),
    );
    let (held_tx, held_rx) = held;
    let (released_tx, released_rx) = released;
    let other = std::thread::spawn(move || {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .unwrap();
        file.lock().unwrap();
        held_tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let at = std::time::Instant::now();
        drop(file);
        released_tx.send(at).unwrap();
    });
    held_rx.recv().unwrap();
    let (answers, theirs) = (Rc::clone(&stand_in.answers), holder.clone());
    *fake.on_start.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
        if *l == theirs {
            answers.set(true);
        }
    }));
    let record = engine.record(&name).unwrap();
    let ((), _) = crate::notes::heard(|| engine.ensure_holder(&record).unwrap());
    let returned = std::time::Instant::now();
    fake.on_start.borrow_mut().take();
    other.join().unwrap();
    let released = released_rx.recv().unwrap();
    assert!(returned > released, "it did not wait for the turn");
    assert_eq!(units_of(&fake, &holder).len(), 1);
}

/// A session's `ensure_holder` that finds the namespace holder answering
/// tells so only in the holder turn: a removal holding it may have asked
/// before the holder began to answer and be about to stop it (ADR 0039).
/// So it waits for the turn, held here by another command, before it says
/// the holder answers, and joins none it found answering outside the turn.
#[test]
fn a_session_finds_the_holder_answering_only_in_the_holder_turn() {
    use crate::backend::fake::FakeHolder;
    let stand_in = FakeHolder::default();
    let (_dir, engine, _fake, name, _holder, _) = holder_removed(&stand_in);
    stand_in.answers.set(true);
    let run = engine.layout.run_dir();
    std::fs::create_dir_all(&run).unwrap();
    let path = run.join(format!("{name}.holder.lock"));
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (released_tx, released_rx) = std::sync::mpsc::channel::<std::time::Instant>();
    let other = std::thread::spawn(move || {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .unwrap();
        file.lock().unwrap();
        held_tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let at = std::time::Instant::now();
        drop(file);
        released_tx.send(at).unwrap();
    });
    held_rx.recv().unwrap();
    let record = engine.record(&name).unwrap();
    engine.ensure_holder(&record).unwrap();
    let returned = std::time::Instant::now();
    other.join().unwrap();
    let released = released_rx.recv().unwrap();
    assert!(
        returned > released,
        "it found it answering outside the turn"
    );
}

/// A removal that may stop the namespace holder holds the holder turn from
/// its last ask whether it answers through the manager's stop: a holder
/// that begins to answer in between cannot be found answering by a session
/// then, which would join a namespace about to end (ADR 0039).
#[test]
fn a_removal_holds_the_holder_turn_through_the_holder_stop() {
    use crate::backend::fake::FakeHolder;
    let stand_in = FakeHolder::default();
    let (_dir, engine, fake, name) = started_with_a_silent_holder(&stand_in);
    let holder = engine.label(&name, Unit::Holder).unwrap();
    let seen = Rc::new(std::cell::Cell::new(None));
    let (hook_engine, hook_name, hook_seen, theirs) = (
        Rc::clone(&engine),
        name.clone(),
        Rc::clone(&seen),
        holder.clone(),
    );
    let answers = Rc::clone(&stand_in.answers);
    *fake.on_stop.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
        if *l == theirs {
            // It begins to answer as the manager is told to stop it.
            answers.set(true);
            let free = hook_engine
                .holder_turn(&hook_name, false)
                .unwrap()
                .is_some();
            hook_seen.set(Some(free));
        }
    }));
    let _ = crate::notes::heard(|| engine.start_sandbox(&alice(), &name));
    fake.on_stop.borrow_mut().take();
    assert_eq!(
        seen.get(),
        Some(false),
        "the holder turn was free during its stop"
    );
}

/// The same in the undo of a failed `sandbox start`: the start removed the
/// silent namespace holder and installed its own, then the gateway was
/// refused. The undo stops the one it installed in the holder turn, held
/// from its last ask whether it answers through the manager's stop: as that
/// holder begins to answer then, no session can find it answering and join
/// a namespace about to end (ADR 0039).
#[test]
fn a_failed_starts_undo_holds_the_holder_turn_through_the_holder_stop() {
    use crate::backend::fake::FakeHolder;
    use std::cell::Cell;
    let stand_in = FakeHolder::default();
    let (_dir, engine, fake, name) = started_with_a_silent_holder(&stand_in);
    let [holder, proxy, gateway] = [Unit::Holder, Unit::Proxy, Unit::Runtime(GATEWAY)]
        .map(|u| engine.label(&name, u).unwrap());
    let (stops, seen) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(None)));
    let (hook_engine, hook_name, count, hook_seen, theirs, answers) = (
        Rc::downgrade(&engine),
        name.clone(),
        Rc::clone(&stops),
        Rc::clone(&seen),
        holder.clone(),
        Rc::clone(&stand_in.answers),
    );
    *fake.on_stop.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
        if *l != theirs {
            return;
        }
        count.set(count.get() + 1);
        // The first is the start's removal, before its install; the second
        // the undo's, as the holder it installed begins to answer.
        if count.get() == 2 {
            answers.set(true);
            let engine = hook_engine.upgrade().unwrap();
            let free = engine.holder_turn(&hook_name, false).unwrap().is_some();
            hook_seen.set(Some(free));
        }
    }));
    *fake.refuse.borrow_mut() = Some(gateway.as_str().to_owned());

    let (err, _) = crate::notes::heard(|| engine.start_sandbox(&alice(), &name).unwrap_err());
    fake.on_stop.borrow_mut().take();
    fake.refuse.borrow_mut().take();
    assert!(err.to_string().contains("refused"), "{err}");
    assert_eq!(stops.get(), 2, "{:?}", fake.stopped.borrow());
    assert_eq!(
        seen.get(),
        Some(false),
        "the holder turn was free during the undo's stop of the holder"
    );
    assert!(units_of(&fake, &holder).is_empty());
    assert!(units_of(&fake, &proxy).is_empty());
    assert!(matches!(
        state_of(&engine, &name),
        SandboxState::Failed { .. }
    ));
}

/// The same undo, the namespace holder the start installed beginning to
/// answer before the undo asks: a session may have joined its network
/// namespace, so the undo leaves it installed and never stops it, removes
/// the rest, and the entry closing its removal says what it left and why.
#[test]
fn a_failed_starts_undo_leaves_a_namespace_holder_that_began_to_answer() {
    use crate::backend::fake::FakeHolder;
    let stand_in = FakeHolder::default();
    let (_dir, engine, fake, name) = started_with_a_silent_holder(&stand_in);
    let [holder, proxy, gateway] = [Unit::Holder, Unit::Proxy, Unit::Runtime(GATEWAY)]
        .map(|u| engine.label(&name, u).unwrap());
    let (answers, theirs) = (Rc::clone(&stand_in.answers), holder.clone());
    *fake.on_start.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
        if *l == theirs {
            answers.set(true);
        }
    }));
    *fake.refuse.borrow_mut() = Some(gateway.as_str().to_owned());
    let from = engine.audit(None).unwrap().len();

    let (err, _) = crate::notes::heard(|| engine.start_sandbox(&alice(), &name).unwrap_err());
    fake.on_start.borrow_mut().take();
    fake.refuse.borrow_mut().take();
    assert!(err.to_string().contains("refused"), "{err}");
    // Stopped once, by the start's removal before its install.
    let holder_stops = fake
        .stopped
        .borrow()
        .iter()
        .filter(|l| **l == holder)
        .count();
    assert_eq!(holder_stops, 1, "{:?}", fake.stopped.borrow());
    let [ours] = units_of(&fake, &holder).try_into().unwrap();
    assert_eq!(ours.args, ["holder", "run", "home"]);
    assert!(units_of(&fake, &proxy).is_empty());
    let entries = entries_after(&engine, from);
    let (_, result, message) = entries
        .iter()
        .rev()
        .find(|(command, ..)| command == "services removed")
        .unwrap();
    assert_eq!(*result, AuditResult::Ok, "{entries:?}");
    assert_eq!(
        *message,
        format!(
            "removed {proxy}; left {holder} installed: it answers, so a session may have joined its network namespace"
        )
    );
}

/// A Hermes sandbox on a backend whose sessions join a namespace holder,
/// `stand_in`, started, its namespace holder not answering, and its
/// engine shared so that a test's hook can run a session's steps on it.
fn started_with_a_silent_holder(
    stand_in: &crate::backend::fake::FakeHolder,
) -> (TempDir, Rc<Engine>, Rc<FakeServices>, SandboxName) {
    let backend =
        FakeBackend::available(BackendKind::Bubblewrap).with_namespace_holder(stand_in.clone());
    let (dir, engine, fake, name) = sandbox_with_services_on(backend, Some(RuntimeKind::Hermes));
    engine.start_sandbox(&alice(), &name).unwrap();
    stand_in.answers.set(false);
    fake.stopped.borrow_mut().clear();
    (dir, Rc::new(engine), fake, name)
}

/// An ordinary `sandbox start` whose checks found no namespace holder
/// answering, so it removes the one installed with the others. After that
/// first look, once the start removed its last service and before it takes
/// the state lock, a session's `ensure_holder` finds none installed,
/// installs one, and joins it as it answers. The start looks again in the
/// holder turn, under its lock: it finds that one and leaves it as it is,
/// never installing its own over it, which would end the session's network
/// namespace and split the sandbox (ADR 0039). Its other services are
/// installed, and it is recorded running.
#[test]
fn a_start_keeps_a_namespace_holder_a_session_installed_after_its_checks() {
    use crate::backend::fake::FakeHolder;
    use std::cell::Cell;
    let stand_in = FakeHolder::default();
    let (_dir, engine, fake, name) = started_with_a_silent_holder(&stand_in);
    let [holder, proxy, gateway] = [Unit::Holder, Unit::Proxy, Unit::Runtime(GATEWAY)]
        .map(|u| engine.label(&name, u).unwrap());
    // Each install of a namespace holder is counted, and it answers once
    // the manager starts it.
    let installs = Rc::new(Cell::new(0));
    let (answers, count, theirs) = (
        Rc::clone(&stand_in.answers),
        Rc::clone(&installs),
        holder.clone(),
    );
    *fake.on_start.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
        if *l == theirs {
            count.set(count.get() + 1);
            answers.set(true);
        }
    }));
    let joined = Rc::new(Cell::new(false));
    let (session, removed, once, sandbox) = (
        Rc::downgrade(&engine),
        proxy.clone(),
        Rc::clone(&joined),
        name.clone(),
    );
    *fake.on_stop.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
        if *l == removed && !once.replace(true) {
            let engine = session.upgrade().unwrap();
            let record = engine.record(&sandbox).unwrap();
            engine.ensure_holder(&record).unwrap();
        }
    }));

    let (started, _) = crate::notes::heard(|| engine.start_sandbox(&alice(), &name).unwrap());
    fake.on_stop.borrow_mut().take();
    fake.on_start.borrow_mut().take();
    assert!(joined.get(), "the session ran after the start's removal");
    assert!(
        fake.stopped.borrow().contains(&holder),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(
        installs.get(),
        1,
        "the session's namespace holder was replaced"
    );
    assert!(!started.labels.contains(&holder), "{:?}", started.labels);
    assert!(started.labels.contains(&proxy), "{:?}", started.labels);
    assert!(started.labels.contains(&gateway), "{:?}", started.labels);
    assert_eq!(units_of(&fake, &holder).len(), 1);
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
}

/// The same start, its install of the gateway refused: its undo removes
/// what it installed, never the namespace holder the session installed and
/// joined after the start's checks, which stays as the only one.
#[test]
fn a_failed_start_leaves_a_namespace_holder_a_session_installed_after_its_checks() {
    use crate::backend::fake::FakeHolder;
    use std::cell::Cell;
    let stand_in = FakeHolder::default();
    let (_dir, engine, fake, name) = started_with_a_silent_holder(&stand_in);
    let [holder, proxy, gateway] = [Unit::Holder, Unit::Proxy, Unit::Runtime(GATEWAY)]
        .map(|u| engine.label(&name, u).unwrap());
    let (answers, theirs) = (Rc::clone(&stand_in.answers), holder.clone());
    *fake.on_start.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
        if *l == theirs {
            answers.set(true);
        }
    }));
    let joined = Rc::new(Cell::new(false));
    let (session, removed, once, sandbox) = (
        Rc::downgrade(&engine),
        proxy.clone(),
        Rc::clone(&joined),
        name.clone(),
    );
    *fake.on_stop.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
        if *l == removed && !once.replace(true) {
            let engine = session.upgrade().unwrap();
            let record = engine.record(&sandbox).unwrap();
            engine.ensure_holder(&record).unwrap();
        }
    }));
    *fake.refuse.borrow_mut() = Some(gateway.as_str().to_owned());

    let (err, _) = crate::notes::heard(|| engine.start_sandbox(&alice(), &name).unwrap_err());
    fake.on_stop.borrow_mut().take();
    fake.on_start.borrow_mut().take();
    fake.refuse.borrow_mut().take();
    assert!(joined.get());
    assert!(err.to_string().contains("refused"), "{err}");
    let [ours] = units_of(&fake, &holder).try_into().unwrap();
    assert_eq!(ours.args, ["holder", "run", "home"]);
    // Removed once by the start's first removal, before the session's
    // install, and never by the undo.
    let holder_stops = fake
        .stopped
        .borrow()
        .iter()
        .filter(|l| **l == holder)
        .count();
    assert_eq!(holder_stops, 1, "{:?}", fake.stopped.borrow());
    assert!(units_of(&fake, &proxy).is_empty());
    assert!(matches!(
        state_of(&engine, &name),
        SandboxState::Failed { .. }
    ));
}

/// An ordinary `sandbox start` that is to install a namespace holder waits
/// for the holder turn, held here by another command, before it looks
/// whether one is there and installs it: the two never both find none.
#[test]
fn a_start_waits_for_the_holder_turn_before_it_installs_a_namespace_holder() {
    use crate::backend::fake::FakeHolder;
    let stand_in = FakeHolder::default();
    let (_dir, engine, fake, name) = started_with_a_silent_holder(&stand_in);
    let holder = engine.label(&name, Unit::Holder).unwrap();
    let path = engine.layout.run_dir().join(format!("{name}.holder.lock"));
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (released_tx, released_rx) = std::sync::mpsc::channel::<std::time::Instant>();
    let other = std::thread::spawn(move || {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .unwrap();
        file.lock().unwrap();
        held_tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let at = std::time::Instant::now();
        drop(file);
        released_tx.send(at).unwrap();
    });
    held_rx.recv().unwrap();
    let installed_at = Rc::new(RefCell::new(None));
    let (at, theirs) = (Rc::clone(&installed_at), holder.clone());
    *fake.on_start.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
        if *l == theirs {
            *at.borrow_mut() = Some(std::time::Instant::now());
        }
    }));
    let started = engine.start_sandbox(&alice(), &name).unwrap();
    fake.on_start.borrow_mut().take();
    other.join().unwrap();
    let released = released_rx.recv().unwrap();
    let installed = installed_at.borrow().expect("the start installed one");
    assert!(installed > released, "it did not wait for the turn");
    assert!(started.labels.contains(&holder), "{:?}", started.labels);
}

/// The namespace holder is the one whose stop failed in step 6, and the
/// manager reads it stopped: the put-back is to remove it and install it
/// again. One that answers all the same is never removed, as its namespace
/// may hold sessions (ADR 0039): it is left as it is, and said so. One
/// answering before the put-back's checks is kept by them; here it begins
/// to answer after them, as the put-back lists what is installed under its
/// lock, so the put-back's own look before the removal is what keeps it.
/// One that does not answer is removed and installed again, in its turn.
#[test]
fn a_put_back_never_removes_a_namespace_holder_that_answers() {
    use crate::backend::fake::FakeHolder;
    use crate::engine::service::{LeftAsItIs, PutBackPlan, PutBackStart};
    let stand_in = FakeHolder::default();
    let (_dir, engine, fake, name, holder, state) = holder_removed(&stand_in);
    fake.seed(holder.as_str());
    fake.unloaded.borrow_mut().push(holder.clone());
    let answers = Rc::clone(&stand_in.answers);
    *fake.on_installed.borrow_mut() = Some(Box::new(move || answers.set(true)));
    let plan = PutBackPlan {
        absent: &[],
        replace: Some(&holder),
        unsure: None,
        state: &state,
    };
    let put = engine.put_back_services(&alice(), &name, &plan).unwrap();
    fake.on_installed.borrow_mut().take();
    let PutBackStart::Installed { started, left, .. } = put else {
        panic!("{put:?}");
    };
    assert!(started.labels.is_empty(), "{started:?}");
    assert!(
        matches!(&left, Some((l, LeftAsItIs::Runs)) if *l == holder),
        "{left:?}"
    );
    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );

    stand_in.answers.set(false);
    let put = engine.put_back_services(&alice(), &name, &plan).unwrap();
    let PutBackStart::Installed { started, left, .. } = put else {
        panic!("{put:?}");
    };
    assert_eq!(started.labels, std::slice::from_ref(&holder));
    assert!(left.is_none(), "{left:?}");
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&holder));
    let [ours] = units_of(&fake, &holder).try_into().unwrap();
    assert_eq!(ours.args, ["holder", "run", "home"]);
}

/// Each service a put-back installs ends the sessions it replaces first,
/// for it alone: the proxy's, a `connect`'s proxy whose processes cannot be
/// looked at, cannot be ended, so the proxy is not installed and nothing is
/// asked of the manager for it; the gateway, whose sessions are ended, is
/// installed all the same. The proxy is said not installed, and why, and the
/// sandbox recorded failed.
#[test]
fn a_put_back_whose_proxy_sessions_cannot_be_ended_still_puts_the_gateway_back() {
    use crate::engine::service::{PutBackPlan, PutBackStart};
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    engine.start_sandbox(&alice(), &name).unwrap();
    let engine = engine.with_stop_members(|_, session, _| match session.kind {
        SessionKind::Proxy => Err(crate::lifecycle::process::PsError::new("ps failed")),
        _ => Ok(crate::lifecycle::stop::Stopped::Gone),
    });
    // Step 6 removed both; a `connect` started a proxy since.
    fake.started.borrow_mut().clear();
    stand_in_proxy(&engine, &name);
    let state = state_of(&engine, &name);
    let absent = [proxy.clone(), gateway.clone()];
    let plan = PutBackPlan {
        absent: &absent,
        replace: None,
        unsure: None,
        state: &state,
    };
    let put = engine.put_back_services(&alice(), &name, &plan).unwrap();
    let PutBackStart::Installed {
        started, failed, ..
    } = put
    else {
        panic!("{put:?}");
    };
    assert_eq!(started.labels, std::slice::from_ref(&gateway));
    let [declined] = failed.as_slice() else {
        panic!("{failed:?}");
    };
    assert_eq!(declined.label, proxy);
    assert!(!declined.asked);
    assert!(
        declined.why.contains("could not stop the proxy session"),
        "{declined:?}"
    );
    assert!(units_of(&fake, &proxy).is_empty());
    assert_eq!(units_of(&fake, &gateway).len(), 1);
    assert!(matches!(
        state_of(&engine, &name),
        SandboxState::Failed { reason } if reason.contains(&format!("did not install {proxy} ("))
    ));
    // The `connect`'s proxy stays open.
    let open = engine.state.sessions(&name, true).unwrap();
    assert!(
        open.iter().any(|s| s.kind == SessionKind::Proxy),
        "{open:?}"
    );
}

/// An audit log whose next `finish` fails once armed, as a full disk
/// would, after the work it closes was done.
struct UnfinishingAudit {
    inner: JsonlAuditLog,
    armed: Rc<std::cell::Cell<bool>>,
}

impl AuditLog for UnfinishingAudit {
    fn begin<'l>(
        &self,
        lock: &'l StateLock,
        intent: Intent,
    ) -> crate::audit::Result<AuditTicket<'l>> {
        self.inner.begin(lock, intent)
    }

    fn finish(&self, ticket: AuditTicket<'_>, outcome: Outcome) -> crate::audit::Result<()> {
        if self.armed.replace(false) {
            drop(ticket);
            return Err(AuditError::Io {
                path: "audit.jsonl".into(),
                source: std::io::Error::other("disk full"),
            });
        }
        self.inner.finish(ticket, outcome)
    }

    fn finish_entry(
        &self,
        lock: &StateLock,
        entry: u64,
        outcome: Outcome,
    ) -> crate::audit::Result<()> {
        self.inner.finish_entry(lock, entry, outcome)
    }

    fn entries(&self, filter: &AuditFilter) -> crate::audit::Result<Vec<AuditEntry>> {
        self.inner.entries(filter)
    }

    fn verify(&self) -> crate::audit::Result<VerifyReport> {
        self.inner.verify()
    }

    fn check(&self) -> crate::audit::Result<()> {
        self.inner.check()
    }
}

/// A put-back whose start entry cannot be closed after the manager took
/// the proxy's install and refused the gateway's: what the manager took and
/// what it refused are told apart from the failure after them, never folded
/// into "not started again".
#[test]
fn a_put_back_whose_start_entry_cannot_be_closed_says_what_the_manager_took() {
    use crate::engine::service::{PutBackPlan, PutBackStart};
    let (_dir, mut engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    engine.start_sandbox(&alice(), &name).unwrap();
    fake.started.borrow_mut().clear();
    *fake.refuse.borrow_mut() = Some(gateway.as_str().to_owned());
    let armed = Rc::new(std::cell::Cell::new(false));
    engine.audit = Box::new(UnfinishingAudit {
        inner: JsonlAuditLog::new(engine.layout.audit_log()),
        armed: Rc::clone(&armed),
    });
    let state = state_of(&engine, &name);
    let absent = [proxy.clone(), gateway.clone()];
    let plan = PutBackPlan {
        absent: &absent,
        replace: None,
        unsure: None,
        state: &state,
    };
    armed.set(true);
    let put = engine.put_back_services(&alice(), &name, &plan).unwrap();
    fake.refuse.borrow_mut().take();
    let PutBackStart::FailedAfterInstalls {
        error,
        accepted,
        left: None,
        failed,
        recorded,
    } = put
    else {
        panic!("{put:?}");
    };
    assert!(error.to_string().contains("disk full"), "{error}");
    // The record was written before the entry failed: that is the audit
    // log's failure, not the record's.
    assert!(
        matches!(&recorded, Some(SandboxState::Failed { .. })),
        "{recorded:?}"
    );
    assert_eq!(state_of(&engine, &name), recorded.unwrap());
    assert_eq!(accepted, std::slice::from_ref(&proxy));
    let [refused] = failed.as_slice() else {
        panic!("{failed:?}");
    };
    assert_eq!(refused.label, gateway);
    assert!(refused.asked);
    assert_eq!(units_of(&fake, &proxy).len(), 1);
}

/// A put-back that installed some services again and not others recorded
/// the sandbox failed, with those it installed kept. An update reads a
/// sandbox not recorded running as one that was not running: it would
/// remove them in its step 6 and not install them again. So it is refused,
/// its dry run and its preflight too, saying how to put the services back,
/// and nothing is stopped. With none installed, it goes on as before.
#[test]
fn an_update_of_a_sandbox_recorded_failed_with_services_installed_is_refused() {
    let (_dir, engine, fake, name) = hermes_with_services();
    engine.start_sandbox(&alice(), &name).unwrap();
    fake.stopped.borrow_mut().clear();
    let reason = "start failed: could not install x (refused x)";
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let mut record = engine.state.get(&name)?.unwrap();
                record.state = SandboxState::Failed {
                    reason: reason.to_owned(),
                };
                Ok(engine.state.put(lock, &record)?)
            },
        )
        .unwrap();
    let installed = engine.installed_labels(&name).unwrap();
    for confirm in [Confirm::DryRun, Confirm::Yes] {
        let err = engine
            .update_runtime(&alice(), &name, confirm)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(&format!(
                "sandbox home is recorded failed ({reason}) with services of it installed, so it was not updated and nothing was changed"
            )),
            "{err}"
        );
        assert!(
            err.contains("Run `enclos sandbox start home` to put its services back as a whole, or `enclos sandbox stop home` to remove them"),
            "{err}"
        );
    }
    let err = engine.update_preflight(&name).unwrap_err().to_string();
    assert!(err.contains("is recorded failed"), "{err}");
    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(engine.installed_labels(&name).unwrap(), installed);

    fake.started.borrow_mut().clear();
    let planned = engine
        .update_runtime(&alice(), &name, Confirm::DryRun)
        .unwrap();
    assert!(matches!(planned, Planned::DryRun(_)), "{planned:?}");
}

/// What an update that failed in step 6 tells the person to do first: put
/// the services back as a whole, then update again.
const PUT_BACK_FIRST: &str = "run `enclos sandbox start home` to put its services back as a whole, then run `enclos runtime update home` again";

/// The sandbox's recorded state is one a put-back that left services out
/// records, which only a whole start or a stop replaces.
fn awaiting_repair(engine: &Engine, name: &SandboxName) -> String {
    match state_of(engine, name) {
        SandboxState::Failed { reason }
            if reason.starts_with(crate::engine::service::NOT_ALL_PUT_BACK) =>
        {
            reason
        }
        other => panic!("not awaiting a whole start: {other:?}"),
    }
}

/// The last finished `runtime update` audit entry's result and message.
fn last_update_entry(engine: &Engine) -> (AuditResult, String) {
    let entry = engine
        .audit(None)
        .unwrap()
        .into_iter()
        .rfind(|e| e.intent.command == "runtime update")
        .expect("a runtime update entry");
    let finished = entry.finished.expect("finished");
    (finished.outcome.result, finished.outcome.message)
}

/// A running Hermes sandbox has a unit under its prefix that an earlier
/// enclos installed for a service its runtime no longer declares, and that
/// runs. Step 6 of an update removes the gateway and it, then the proxy
/// refuses its stop. The put-back installs the gateway again, but has no
/// unit to build for the older one: it names it as not put back, never
/// drops it, records the sandbox failed and awaiting a whole start, and the
/// person is told to put the services back first. The next update is
/// refused, nothing stopped and nothing run.
#[test]
fn a_put_back_names_an_older_unit_it_cannot_install_again() {
    let (_dir, engine, fake, name) = hermes_with_services();
    engine.start_sandbox(&alice(), &name).unwrap();
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    let older = ServiceLabel::parse(&proxy.as_str().replace(".proxy", ".mail")).unwrap();
    fake.seed(older.as_str());
    fake.stopped.borrow_mut().clear();
    *fake.refuse_stop.borrow_mut() = Some(proxy.as_str().to_owned());
    *fake.refuse_stop_once.borrow_mut() = true;

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    assert_eq!(*fake.stopped.borrow(), [gateway.clone(), older.clone()]);
    assert_eq!(units_of(&fake, &gateway).len(), 1, "the gateway is back");
    assert!(units_of(&fake, &older).is_empty());
    assert!(
        said.contains(&format!(
            "{older}, which step 6 removed, was not installed again (the sandbox's runtime no longer declares it"
        )),
        "{said}"
    );
    assert!(said.contains("enclos cannot put it back"), "{said}");
    assert!(said.contains(PUT_BACK_FIRST), "{said}");
    assert!(!said.contains("Fix the cause, then run"), "{said}");
    let reason = awaiting_repair(&engine, &name);
    assert!(
        reason.contains(&format!("did not install {older} (")),
        "{reason}"
    );
    let (result, message) = last_update_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
    assert!(
        message.contains(&format!("; {older} was not installed again (")),
        "{message}"
    );

    let units = fake.started.borrow().clone();
    let err = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    assert!(err.contains("is recorded failed"), "{err}");
    assert_eq!(*fake.stopped.borrow(), [gateway, older]);
    assert_eq!(*fake.started.borrow(), units);
}

/// Step 6's first stop, of the gateway, ends and removes it, then fails, as
/// systemd's stop can fail after `systemctl stop`; and the recovery's first
/// listing then fails. Nothing tells whether the gateway runs, so the
/// update records the sandbox failed and awaiting a whole start, says the
/// stop may have ended it, and tells the person to put the services back
/// first, never to update again at once. The next update is refused.
#[test]
fn a_first_stop_that_failed_with_nothing_readable_after_it_asks_for_a_whole_start_first() {
    let (_dir, engine, fake, name) = hermes_with_services();
    engine.start_sandbox(&alice(), &name).unwrap();
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    fake.stopped.borrow_mut().clear();
    *fake.remove_then_fail.borrow_mut() = Some(gateway.as_str().to_owned());
    let manager = Rc::downgrade(&fake);
    *fake.on_failed_stop.borrow_mut() = Some(Box::new(move |_| {
        if let Some(manager) = manager.upgrade() {
            *manager.refuse_installed.borrow_mut() = true;
            *manager.refuse_installed_once.borrow_mut() = true;
        }
    }));

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    fake.on_failed_stop.borrow_mut().take();
    fake.remove_then_fail.borrow_mut().take();
    assert!(
        said.contains(&format!(
            "The stop of {gateway} failed, and may have ended it before it failed."
        )),
        "{said}"
    );
    assert!(
        said.contains("the service manager did not answer"),
        "{said}"
    );
    assert!(said.contains("The sandbox is recorded failed"), "{said}");
    assert!(said.contains(PUT_BACK_FIRST), "{said}");
    assert!(!said.contains("Fix the cause, then run"), "{said}");
    assert!(units_of(&fake, &gateway).is_empty());
    assert_eq!(units_of(&fake, &proxy).len(), 1);
    awaiting_repair(&engine, &name);
    let (result, message) = last_update_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
    assert!(
        message.contains(&format!(
            "; the stop of {gateway} failed and may have ended it"
        )),
        "{message}"
    );
    assert!(
        message.ends_with("; recorded the sandbox failed"),
        "{message}"
    );

    let err = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    assert!(err.contains("is recorded failed"), "{err}");
}

/// A runtime-only pause (`agent rm`, `agent export`, a restart) stops the
/// runtime's services and keeps the rest. Here no namespace holder is
/// installed when it looks, and a session's `ensure_holder` installs one
/// after the pause listed the others and before its removal lists: the
/// removal stops the runtime's services it found, chosen by name, and never
/// that namespace holder, which a session may have joined (ADR 0039).
#[test]
fn a_runtime_pause_never_stops_a_namespace_holder_installed_after_it_looked() {
    use crate::backend::fake::FakeHolder;
    use std::cell::Cell;
    let stand_in = FakeHolder::default();
    let (_dir, engine, fake, name) = started_with_a_silent_holder(&stand_in);
    let [holder, proxy, gateway] = [Unit::Holder, Unit::Proxy, Unit::Runtime(GATEWAY)]
        .map(|u| engine.label(&name, u).unwrap());
    fake.started.borrow_mut().retain(|u| u.label != holder);
    let listings = Rc::new(Cell::new(0));
    let (count, manager, theirs) = (Rc::clone(&listings), Rc::downgrade(&fake), holder.clone());
    // The pause's look, then its listing of the others; the third is the
    // removal's.
    *fake.on_installed.borrow_mut() = Some(Box::new(move || {
        count.set(count.get() + 1);
        if count.get() == 3 {
            manager.upgrade().unwrap().seed(theirs.as_str());
        }
    }));

    let paused = engine.pause_runtime(&alice(), &name, "for a test").unwrap();
    fake.on_installed.borrow_mut().take();
    assert_eq!(
        listings.get(),
        3,
        "the namespace holder came at the removal"
    );
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    assert_eq!(units_of(&fake, &holder).len(), 1);
    assert_eq!(units_of(&fake, &proxy).len(), 1);
    assert!(units_of(&fake, &gateway).is_empty());

    engine.resume_runtime(&alice(), &name, paused).unwrap();
    assert_eq!(units_of(&fake, &gateway).len(), 1);
    assert_eq!(units_of(&fake, &holder).len(), 1);
}

/// A sandbox recorded failed by a put-back that left services out keeps
/// that reason when a session's work fails, as it does when one starts
/// ([`crate::engine::service::awaits_repair`]): the next update must still
/// refuse it. Any other state is marked failed by the session, as before.
#[test]
fn a_failing_session_keeps_a_failure_that_awaits_a_whole_start() {
    let (_dir, engine, _fake, name) = hermes_with_services();
    let set = |state: SandboxState| {
        engine
            .write(
                &alice(),
                "test",
                None,
                |_| String::new(),
                |lock| {
                    let mut record = engine.state.get(&name)?.unwrap();
                    record.state = state.clone();
                    Ok(engine.state.put(lock, &record)?)
                },
            )
            .unwrap();
    };
    let fail = || {
        engine
            .write(
                &alice(),
                "exec",
                Some(name.to_string()),
                |_: &()| String::new(),
                |lock| {
                    engine.failed_on_error::<()>(
                        lock,
                        &name,
                        "exec",
                        Err(Error::Session {
                            what: "it could not start".into(),
                        }),
                    )
                },
            )
            .unwrap_err()
    };
    let repair = crate::engine::service::not_all_put_back("start failed: x");
    set(repair.clone());
    fail();
    assert_eq!(state_of(&engine, &name), repair);

    set(SandboxState::Running);
    fail();
    assert_eq!(
        state_of(&engine, &name),
        SandboxState::Failed {
            reason: "exec failed: it could not start".to_owned()
        }
    );
}

/// Step 9 of an update of a sandbox that had no services when it began:
/// a `sandbox start` ran after step 6 let the lifecycle turn go, installed
/// the services and recorded the sandbox running. That start stands, and
/// its services, started while the updater ran, are started again on what
/// it left and said to be (`StartedMeanwhile`), never reported as a
/// sandbox without services. An `exec` meanwhile, which installs none,
/// leaves it running without services; a stop meanwhile leaves it stopped.
#[test]
fn step_nine_says_and_restarts_the_services_a_start_installed_meanwhile() {
    use crate::engine::ServicesAfter;
    let (_dir, engine, fake, name) = hermes_with_services();
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    engine.start_sandbox(&alice(), &name).unwrap();
    fake.stopped.borrow_mut().clear();
    for (installed, was_running) in [(false, false), (false, true)] {
        let after = engine
            .services_after_update(&alice(), &name, installed, was_running)
            .unwrap();
        assert_eq!(after, ServicesAfter::StartedMeanwhile);
        assert_eq!(
            *fake.stopped.borrow(),
            [gateway.clone(), proxy.clone()],
            "started again"
        );
        assert_eq!(units_of(&fake, &gateway).len(), 1);
        assert_eq!(units_of(&fake, &proxy).len(), 1);
        assert_eq!(state_of(&engine, &name), SandboxState::Running);
        fake.stopped.borrow_mut().clear();
    }

    // Running with none installed, as an `exec` meanwhile leaves it.
    fake.started.borrow_mut().clear();
    let after = engine
        .services_after_update(&alice(), &name, false, false)
        .unwrap();
    assert_eq!(after, ServicesAfter::NotInstalledRunning);
    assert!(fake.started.borrow().is_empty());

    // Stopped meanwhile, it stays stopped with none installed.
    engine.start_sandbox(&alice(), &name).unwrap();
    done(engine.stop_sandbox(&alice(), &name, Confirm::Yes).unwrap());
    let after = engine
        .services_after_update(&alice(), &name, true, true)
        .unwrap();
    assert_eq!(after, ServicesAfter::NotInstalled);
    assert!(fake.started.borrow().is_empty());
    assert_eq!(state_of(&engine, &name), SandboxState::Stopped);
}

// Races and failures of `runtime update` at its own steps (ADR 0074,
// proposed). A barrier the update calls at each step (`UpdateAt`) runs
// another command of the sandbox in between, on the same thread, or lets a
// second engine on the same folder run it on another; the updater's
// process is a stand-in `/bin/sh`, started and recorded under the state
// lock in place of the backend's, so no proxy starts. The rest of the
// session (its audit entry, the wait, the end) and every other step is the
// engine's own.

use crate::engine::runtime::{UpdateAt, UpdateSeen};
use crate::engine::start::Started;
use crate::model::session::{SessionId, SessionRecord};
use std::cell::Cell;

/// What the stand-in updater records its session as.
fn stand_in_session(
    engine: &Engine,
    lock: &StateLock,
    name: &SandboxName,
    child: &std::process::Child,
) -> Result<SessionRecord> {
    let record = engine.record(name)?;
    let (version, snapshot) = engine.state.active_policy(name)?.unwrap();
    let mut session = SessionRecord {
        id: SessionId(0),
        sandbox: name.clone(),
        kind: SessionKind::Exec,
        service: None,
        version: version.version,
        snapshot: snapshot.id,
        compiled: None,
        root: crate::lifecycle::process::reference_of_child(child)?,
        pgid: Some(child.id()),
        cgroup: None,
        tracked: Vec::new(),
        started_at: crate::model::now(),
        ended_at: None,
    };
    session.id = engine.state.start_session(lock, &session, &record)?;
    Ok(session)
}

/// Starts `script` as the updater, its output to the update's pipe, in a
/// group of its own as the backend's would be, and counts each start in
/// `spawned`; `then` runs once it is recorded, still under the state lock.
fn stand_in_updater(
    engine: &mut Engine,
    script: &'static str,
    spawned: &Rc<Cell<usize>>,
    then: impl Fn(u32) + 'static,
) {
    use std::os::unix::process::CommandExt;
    let spawned = Rc::clone(spawned);
    engine.update_spawn = Some(Box::new(move |engine, lock, name, out, started| {
        spawned.set(spawned.get() + 1);
        let piped = || {
            out.try_clone().map_err(|e| Error::Session {
                what: format!("{e}"),
            })
        };
        // Unmarked: a test starting a program holding a marker meanwhile
        // must not have its marker held by this one.
        let child = spawn_unmarked(
            std::process::Command::new("/bin/sh")
                .args(["-c", script])
                .stdin(std::process::Stdio::null())
                .stdout(piped()?)
                .stderr(piped()?)
                .process_group(0),
        )
        .map_err(|e| Error::Session {
            what: format!("{e}"),
        })?;
        started.set(true);
        let session = stand_in_session(engine, lock, name, &child)?;
        then(child.id());
        Ok(Started {
            session,
            child,
            unreachable: None,
            prepared: (),
        })
    }));
}

/// The barrier, running `at` at each step.
fn at_each_step(engine: &mut Engine, at: impl Fn(&Engine, UpdateAt) + 'static) {
    engine.update_at = Some(Box::new(at));
}

/// A running Hermes sandbox with its services, whose install stamp says
/// `version`.
fn running_hermes(version: &str) -> (TempDir, Engine, Rc<FakeServices>, SandboxName) {
    let (dir, engine, fake, name) = hermes_with_services();
    write_stamp(&engine, &name, version);
    engine.start_sandbox(&alice(), &name).unwrap();
    fake.stopped.borrow_mut().clear();
    (dir, engine, fake, name)
}

/// The install stamp Hermes reads its own version from.
fn stamp_path(engine: &Engine, name: &SandboxName) -> std::path::PathBuf {
    engine
        .layout
        .sandbox_home(name.as_str())
        .join(".hermes/hermes-agent/install-stamp.json")
}

fn write_stamp(engine: &Engine, name: &SandboxName, version: &str) {
    std::fs::write(
        stamp_path(engine, name),
        format!("{{\"baseVersion\": \"{version}\"}}"),
    )
    .unwrap();
}

fn open_sessions(engine: &Engine, name: &SandboxName) -> Vec<SessionId> {
    engine
        .state
        .sessions(name, true)
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect()
}

/// Update A waits at its first updater command, after step 6 let the
/// lifecycle turn go: update B of the same sandbox is refused before it
/// reads anything, its dry run and its plan too, and so is a `sandbox
/// start`: none truncates A's log, stops a service, ends a session or
/// records anything. A then runs its updater and puts its own services
/// back, and once it ended, an update may begin again.
#[test]
fn a_second_update_and_a_start_are_refused_while_an_update_runs() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let refused = Rc::new(RefCell::new(Vec::new()));
    let (seen, manager) = (Rc::clone(&refused), Rc::downgrade(&fake));
    at_each_step(&mut engine, move |engine, at| {
        if at != UpdateAt::Command(0) {
            return;
        }
        let name: SandboxName = "home".parse().unwrap();
        let fake = manager.upgrade().unwrap();
        let log = engine.update_log(&name);
        std::fs::write(&log, "update A's output\n").unwrap();
        let (stopped, started) = (fake.stopped.borrow().clone(), fake.started.borrow().len());
        let (state, sessions) = (state_of(engine, &name), open_sessions(engine, &name));
        let mut said = seen.borrow_mut();
        for confirm in [Confirm::Yes, Confirm::DryRun] {
            said.push(
                engine
                    .update_runtime(&alice(), &name, confirm)
                    .unwrap_err()
                    .to_string(),
            );
        }
        said.push(engine.update_plan(&name).unwrap_err().to_string());
        said.push(
            engine
                .start_sandbox(&alice(), &name)
                .unwrap_err()
                .to_string(),
        );
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "update A's output\n"
        );
        assert_eq!(*fake.stopped.borrow(), stopped);
        assert_eq!(fake.started.borrow().len(), started);
        assert_eq!(state_of(engine, &name), state);
        assert_eq!(open_sessions(engine, &name), sessions);
    });

    let end = done(
        engine
            .update_runtime(&alice(), &name, Confirm::Yes)
            .unwrap(),
    );
    let refused = refused.borrow();
    for said in &refused[..3] {
        assert!(
            said.contains("a runtime update of sandbox home is already running, so this one did not start. No logical sandbox or update state was changed (local housekeeping may have occurred)"),
            "{said}"
        );
    }
    assert!(
        refused[3].contains("a runtime update of sandbox home is running, so it was not started and nothing was changed"),
        "{}",
        refused[3]
    );
    assert_eq!(spawned.get(), 1);
    assert!(end.succeeded && !end.cancelled, "{end:?}");
    assert_eq!(end.services, crate::engine::ServicesAfter::StartedAgain);
    assert_eq!(units_of(&fake, &gateway).len(), 1);
    assert_eq!(units_of(&fake, &proxy).len(), 1);
    assert_eq!(state_of(&engine, &name), SandboxState::Running);

    engine.update_at = None;
    let planned = engine
        .update_runtime(&alice(), &name, Confirm::DryRun)
        .unwrap();
    assert!(matches!(planned, Planned::DryRun(_)), "{planned:?}");
}

/// A `sandbox stop` running on another thread, once one started.
type StopRunning = Rc<RefCell<Option<std::thread::JoinHandle<std::result::Result<(), String>>>>>;

/// Runs, at the step `when` of an update, a `sandbox stop` from another
/// command ([`stop_from_another_command`]), kept in `stopper` to be joined.
fn stop_at(engine: &mut Engine, dir: &TempDir, when: UpdateAt) -> StopRunning {
    let root = root_of(dir);
    let stopper = Rc::new(RefCell::new(None));
    let kept = Rc::clone(&stopper);
    at_each_step(engine, move |engine, at| {
        if at == when {
            *kept.borrow_mut() = Some(stop_from_another_command(engine, root.clone()));
        }
    });
    stopper
}

/// What the stop [`stop_at`] ran answered, once it ended.
fn stop_ended(stopper: &StopRunning) -> std::result::Result<(), String> {
    stopper
        .borrow_mut()
        .take()
        .expect("a stop ran")
        .join()
        .unwrap()
}

/// A `sandbox stop` after step 6 and before the first updater command
/// cancels the update: no updater ever starts, the update ends failed with
/// the sandbox as the stop left it, stopped with nothing installed, never
/// started again, and the stop succeeds once it saw the update end.
#[test]
fn a_stop_before_the_updater_starts_cancels_the_update() {
    let (dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let stopper = stop_at(&mut engine, &dir, UpdateAt::Command(0));

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    stop_ended(&stopper).unwrap();
    assert!(
        said.contains("cancelled its runtime update before the Hermes updater ran, so nothing was updated and Hermes 0.23.1 stays recorded"),
        "{said}"
    );
    assert_eq!(spawned.get(), 0, "no updater started");
    assert_eq!(state_of(&engine, &name), SandboxState::Stopped);
    assert!(engine.installed_labels(&name).unwrap().is_empty());
    assert!(fake.started.borrow().is_empty(), "nothing started again");
    let (result, message) = last_update_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
    assert!(
        message.contains("cancelled it before its updater ran"),
        "{message}"
    );
    let stop = engine
        .audit(None)
        .unwrap()
        .into_iter()
        .rfind(|e| e.intent.command == "sandbox stop")
        .unwrap();
    let stop = stop.finished.unwrap().outcome.message;
    assert!(
        stop.ends_with("; cancelled the runtime update that ran"),
        "{stop}"
    );

    // The next update is not held back by that cancellation.
    engine.update_at = None;
    assert!(matches!(
        engine.update_runtime(&alice(), &name, Confirm::DryRun),
        Ok(Planned::DryRun(_))
    ));
}

/// A runtime whose update is two commands, as OpenClaw's installer then its
/// `doctor`, each the stand-in starts.
struct TwoCommands(Box<dyn crate::runtime::RuntimeAdapter>);

impl crate::runtime::RuntimeAdapter for TwoCommands {
    fn kind(&self) -> RuntimeKind {
        self.0.kind()
    }
    fn version(&self) -> &'static str {
        self.0.version()
    }
    fn endpoints(&self) -> &'static str {
        self.0.endpoints()
    }
    fn installer(&self) -> crate::runtime::Installer {
        self.0.installer()
    }
    fn update(&self) -> crate::runtime::RuntimeUpdate {
        let command = || crate::runtime::SandboxCommand::new(vec!["true".into()]);
        crate::runtime::RuntimeUpdate {
            installer: false,
            commands: vec![command(), command()],
        }
    }
    fn home_files(&self, backend: BackendKind) -> Vec<crate::runtime::HomeFile> {
        self.0.home_files(backend)
    }
    fn login(&self) -> String {
        self.0.login()
    }
    fn create_agent(
        &self,
        name: &crate::model::agent::AgentName,
    ) -> crate::runtime::SandboxCommand {
        self.0.create_agent(name)
    }
    fn agent_files(&self, name: &crate::model::agent::AgentName) -> String {
        self.0.agent_files(name)
    }
    fn talk(&self, agent: &crate::model::agent::AgentName) -> String {
        self.0.talk(agent)
    }
    fn services(&self) -> Vec<crate::runtime::RuntimeService> {
        self.0.services()
    }
    fn agents_in(
        &self,
        home: &std::path::Path,
    ) -> std::result::Result<Vec<crate::runtime::RuntimeAgentName>, crate::runtime::Unreadable>
    {
        self.0.agents_in(home)
    }
}

/// A `sandbox stop` after the first of two updater commands ran, before
/// the second: the second never starts, and the update ends with what the
/// first did, cancelled, the sandbox as the stop left it.
#[test]
fn a_stop_between_updater_commands_starts_no_other() {
    let (dir, mut engine, _fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo installed", &spawned, |_| {});
    let stopper = stop_at(&mut engine, &dir, UpdateAt::Command(1));
    let runtime = TwoCommands(crate::runtime::adapter(RuntimeKind::Hermes));

    let end = done(
        engine
            .update_runtime_with(&alice(), &name, &runtime, Confirm::Yes)
            .unwrap(),
    );
    stop_ended(&stopper).unwrap();
    assert_eq!(spawned.get(), 1, "the second command never started");
    assert!(end.cancelled && !end.succeeded, "{end:?}");
    assert_eq!(end.session.exit, 0, "the first command's end is kept");
    assert_eq!(end.services, crate::engine::ServicesAfter::NotInstalled);
    assert_eq!(state_of(&engine, &name), SandboxState::Stopped);
    assert!(engine.installed_labels(&name).unwrap().is_empty());
    let (result, message) = last_update_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
    assert!(
        message.contains("cancelled by a `sandbox stop`"),
        "{message}"
    );
}

/// A `sandbox stop` while the updater runs, from another command (a second
/// engine on the same folder, on another thread, as another process would
/// be), once the updater's session is recorded: the stop ends that session
/// with every other and succeeds, and the update ends cancelled with
/// nothing started after it and the sandbox stopped.
#[test]
fn a_stop_while_the_updater_runs_ends_it_and_starts_nothing_after() {
    let (dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    let (tell, recorded) = std::sync::mpsc::channel::<()>();
    stand_in_updater(&mut engine, "exec sleep 30", &spawned, move |_| {
        tell.send(()).unwrap();
    });
    let root = dir.path().join(Root::usual().leaf);
    let stopper = std::thread::spawn(move || {
        recorded.recv().unwrap();
        let other = engine_on(
            vec![Box::new(FakeBackend::available(BackendKind::Seatbelt))],
            Layout::at(root),
        )
        .with_services(Box::new(Rc::new(FakeServices::default())));
        let name: SandboxName = "home".parse().unwrap();
        other
            .stop_sandbox(&alice(), &name, Confirm::Yes)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });

    let end = done(
        engine
            .update_runtime(&alice(), &name, Confirm::Yes)
            .unwrap(),
    );
    stopper.join().unwrap().unwrap();
    assert_eq!(spawned.get(), 1);
    assert!(end.cancelled && !end.succeeded, "{end:?}");
    assert!(end.session.signal.is_some(), "the stop ended it: {end:?}");
    assert_eq!(end.services, crate::engine::ServicesAfter::NotInstalled);
    assert_eq!(state_of(&engine, &name), SandboxState::Stopped);
    assert!(engine.installed_labels(&name).unwrap().is_empty());
    assert!(fake.started.borrow().is_empty(), "nothing started again");
    assert!(open_sessions(&engine, &name).is_empty());
}

/// An audit log whose `finish` fails once armed for the entry of a command
/// named `command`, opened after it is armed.
struct RefusingEntry {
    inner: JsonlAuditLog,
    command: &'static str,
    armed: Rc<Cell<bool>>,
    next: Rc<Cell<bool>>,
}

impl AuditLog for RefusingEntry {
    fn begin<'l>(
        &self,
        lock: &'l StateLock,
        intent: Intent,
    ) -> crate::audit::Result<AuditTicket<'l>> {
        if self.armed.get() && intent.command == self.command {
            self.armed.set(false);
            self.next.set(true);
        }
        self.inner.begin(lock, intent)
    }

    fn finish(&self, ticket: AuditTicket<'_>, outcome: Outcome) -> crate::audit::Result<()> {
        if self.next.replace(false) {
            drop(ticket);
            return Err(AuditError::Io {
                path: "audit.jsonl".into(),
                source: std::io::Error::other("disk full"),
            });
        }
        self.inner.finish(ticket, outcome)
    }

    fn finish_entry(
        &self,
        lock: &StateLock,
        entry: u64,
        outcome: Outcome,
    ) -> crate::audit::Result<()> {
        self.inner.finish_entry(lock, entry, outcome)
    }

    fn entries(&self, filter: &AuditFilter) -> crate::audit::Result<Vec<AuditEntry>> {
        self.inner.entries(filter)
    }

    fn verify(&self) -> crate::audit::Result<VerifyReport> {
        self.inner.verify()
    }

    fn check(&self) -> crate::audit::Result<()> {
        self.inner.check()
    }
}

/// Arms `engine`'s audit log to fail the close of the next entry of
/// `command`.
fn refusing_entry(engine: &mut Engine, command: &'static str) -> Rc<Cell<bool>> {
    let armed = Rc::new(Cell::new(false));
    engine.audit = Box::new(RefusingEntry {
        inner: JsonlAuditLog::new(engine.layout.audit_log()),
        command,
        armed: Rc::clone(&armed),
        next: Rc::new(Cell::new(false)),
    });
    armed
}

/// The updater's process started and its session is recorded, then the
/// audit entry of that session cannot be closed. The update keeps the
/// process all the same: it is stopped and reaped, its end recorded, never
/// left running with no one waiting on it while the services start again;
/// the update fails and says so.
#[test]
fn an_updater_whose_session_entry_cannot_be_closed_is_stopped_not_lost() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    let armed = refusing_entry(&mut engine, "runtime updater");
    let spawned = Rc::new(Cell::new(0));
    let pid = Rc::new(Cell::new(0));
    let seen = Rc::clone(&pid);
    stand_in_updater(&mut engine, "exec sleep 30", &spawned, move |child| {
        seen.set(child)
    });
    armed.set(true);

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    assert!(
        said.contains("could not be closed after it started (")
            && said.contains("so the updater was stopped (TERM then KILL)"),
        "{said}"
    );
    assert!(said.contains("its end was recorded"), "{said}");
    assert_eq!(spawned.get(), 1);
    assert_eq!(
        crate::lifecycle::process::reference(pid.get()).unwrap(),
        None,
        "the updater was stopped and reaped"
    );
    assert!(
        !engine
            .state
            .sessions(&name, true)
            .unwrap()
            .iter()
            .any(|s| s.kind == SessionKind::Exec),
        "its session's end is recorded"
    );
    // The services start again only after that, as for any failed updater.
    assert_eq!(units_of(&fake, &gateway).len(), 1);
    assert_eq!(units_of(&fake, &proxy).len(), 1);
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
    let (result, message) = last_update_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
}

/// The updater succeeds and its new version is recorded, then step 9 cannot
/// put the services back (the gateway's install refused): the result still
/// says the versions, the log and why the services are not as planned, and
/// the run's entry is failed. Then, separately, step 9 succeeds and only
/// the run's own entry cannot be written: the result says that beside all
/// the rest.
#[test]
fn a_step_nine_or_final_entry_failure_keeps_the_rest_of_the_result() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let gateway = engine.label(&name, Unit::Runtime(GATEWAY)).unwrap();
    let stamp = stamp_path(&engine, &name);
    let script: &'static str = Box::leak(
        format!(
            "printf '{{\"baseVersion\": \"0.23.2\"}}' > '{}'",
            stamp.display()
        )
        .into_boxed_str(),
    );
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, script, &spawned, |_| {});
    let manager = Rc::downgrade(&fake);
    let refused = gateway.as_str().to_owned();
    at_each_step(&mut engine, move |_, at| {
        if at == UpdateAt::Reconcile {
            *manager.upgrade().unwrap().refuse.borrow_mut() = Some(refused.clone());
        }
    });

    let end = done(
        engine
            .update_runtime(&alice(), &name, Confirm::Yes)
            .unwrap(),
    );
    fake.refuse.borrow_mut().take();
    assert!(end.succeeded && end.updated, "{end:?}");
    assert_eq!(end.before.as_ref().unwrap().to_string(), "0.23.1");
    assert_eq!(
        end.after.as_ref().unwrap().as_ref().unwrap().to_string(),
        "0.23.2"
    );
    assert_eq!(end.log, engine.update_log(&name));
    assert_eq!(end.services, crate::engine::ServicesAfter::NotReconciled);
    let why = end.services_error.as_deref().unwrap();
    assert!(why.contains("its services were not started again"), "{why}");
    assert!(end.unrecorded.is_none());
    let (result, message) = last_update_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
    assert!(
        message.starts_with("updated from 0.23.1 to 0.23.2"),
        "{message}"
    );

    // Step 9 works, the run's own entry does not.
    engine.update_at = None;
    engine.start_sandbox(&alice(), &name).unwrap();
    write_stamp(&engine, &name, "0.23.1");
    let armed = refusing_entry(&mut engine, "runtime update");
    at_each_step(&mut engine, move |_, at| {
        if at == UpdateAt::Reconcile {
            armed.set(true);
        }
    });
    let end = done(
        engine
            .update_runtime(&alice(), &name, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.succeeded && end.updated, "{end:?}");
    assert_eq!(end.services, crate::engine::ServicesAfter::StartedAgain);
    assert!(end.services_error.is_none());
    assert!(
        end.unrecorded.as_deref().unwrap().contains("disk full"),
        "{end:?}"
    );
    assert_eq!(
        end.after.as_ref().unwrap().as_ref().unwrap().to_string(),
        "0.23.2"
    );
    assert_eq!(units_of(&fake, &gateway).len(), 1);
}

/// A repair obligation, recorded when a failed step 6 could not put the
/// services back, holds with none of them installed, through a whole
/// start that fails (its undo leaving none) and a session that fails:
/// every update is refused, nothing stopped. Only a whole start that
/// succeeds clears it.
#[test]
fn a_repair_obligation_holds_with_no_service_and_through_a_failed_start() {
    let (_dir, engine, fake, name) = hermes_with_services();
    let gateway = engine.label(&name, Unit::Runtime(GATEWAY)).unwrap();
    let repair = crate::engine::service::not_all_put_back("start failed: x");
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let mut record = engine.state.get(&name)?.unwrap();
                record.state = repair.clone();
                Ok(engine.state.put(lock, &record)?)
            },
        )
        .unwrap();
    assert!(engine.installed_labels(&name).unwrap().is_empty());
    let refused = |engine: &Engine| {
        for confirm in [Confirm::DryRun, Confirm::Yes] {
            let said = engine
                .update_runtime(&alice(), &name, confirm)
                .unwrap_err()
                .to_string();
            assert!(said.contains("services it ran are not all back"), "{said}");
        }
        let said = engine.update_plan(&name).unwrap_err().to_string();
        assert!(said.contains("is recorded failed"), "{said}");
    };
    refused(&engine);

    // A whole start whose gateway install the manager refuses: its undo
    // removes what it installed, and the obligation stays, with why.
    *fake.refuse.borrow_mut() = Some(gateway.as_str().to_owned());
    engine.start_sandbox(&alice(), &name).unwrap_err();
    fake.refuse.borrow_mut().take();
    assert!(engine.installed_labels(&name).unwrap().is_empty());
    let reason = awaiting_repair(&engine, &name);
    assert!(reason.contains("; then start failed: "), "{reason}");
    refused(&engine);

    // A whole start that succeeds repairs it.
    engine.start_sandbox(&alice(), &name).unwrap();
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
    assert!(matches!(
        engine.update_runtime(&alice(), &name, Confirm::DryRun),
        Ok(Planned::DryRun(_))
    ));
}

/// An update whose process ended without its cleanup (killed, or the host
/// lost power) leaves its mark: its updater may still run, so the next
/// update and a start are refused, nothing changed, until a `sandbox stop`
/// that ends every session clears it.
#[test]
fn an_update_that_did_not_end_holds_back_the_next_until_a_stop() {
    let (_dir, engine, fake, name) = hermes_with_services();
    std::fs::create_dir_all(engine.layout.run_dir()).unwrap();
    std::fs::write(engine.layout.run_dir().join("home.update.running"), "").unwrap();
    for confirm in [Confirm::DryRun, Confirm::Yes] {
        let said = engine
            .update_runtime(&alice(), &name, confirm)
            .unwrap_err()
            .to_string();
        assert!(
            said.contains("an earlier runtime update of sandbox home did not end"),
            "{said}"
        );
    }
    let said = engine
        .start_sandbox(&alice(), &name)
        .unwrap_err()
        .to_string();
    assert!(
        said.contains("so the sandbox was not started. No logical sandbox or update state was changed (local housekeeping may have occurred)"),
        "{said}"
    );
    assert!(fake.started.borrow().is_empty());

    done(engine.stop_sandbox(&alice(), &name, Confirm::Yes).unwrap());
    assert!(!engine.layout.run_dir().join("home.update.running").exists());
    engine.start_sandbox(&alice(), &name).unwrap();
    assert!(matches!(
        engine.update_runtime(&alice(), &name, Confirm::DryRun),
        Ok(Planned::DryRun(_))
    ));
}

/// What the person confirmed is what the update may interrupt: a plan
/// shown for a stopped sandbox, then a start before the answer, is refused
/// with nothing stopped; so is the same state with another session open
/// in place of the one shown (an end and a start in between), the sessions
/// told apart by id. With nothing changed, the confirmed update runs.
#[test]
fn a_confirmed_update_refuses_what_changed_since_its_plan_was_shown() {
    let (_dir, mut engine, fake, name) = hermes_with_services();
    write_stamp(&engine, &name, "0.23.1");
    let stale = "changed after the update's plan was shown (its runtime, its active policy, its state, its services or its open sessions), so it was not updated and nothing was changed";

    // Stopped when shown, then started.
    let (plan, seen) = engine.update_plan(&name).unwrap();
    assert!(
        plan.changes
            .iter()
            .any(|c| c.contains("keep sandbox home stopped")),
        "{plan:?}"
    );
    engine.start_sandbox(&alice(), &name).unwrap();
    fake.stopped.borrow_mut().clear();
    let installed = engine.installed_labels(&name).unwrap();
    let said = engine
        .update_runtime_confirmed(&alice(), &name, &seen, None)
        .unwrap_err()
        .to_string();
    assert!(said.contains(stale), "{said}");
    assert!(fake.stopped.borrow().is_empty());
    assert_eq!(engine.installed_labels(&name).unwrap(), installed);

    // The same state and services, another session in place of the one
    // shown. Its process is a `sleep` of the test's, so that nothing that
    // stopped it would stop the test.
    let mut job = spawn_unmarked(std::process::Command::new("/bin/sleep").arg("30")).unwrap();
    let job_ref = crate::lifecycle::process::reference_of_child(&job).unwrap();
    let record = |engine: &Engine| {
        engine
            .write(
                &alice(),
                "test",
                None,
                |_| String::new(),
                |lock| {
                    let (version, snapshot) = engine.state.active_policy(&name)?.unwrap();
                    let session = SessionRecord {
                        id: SessionId(0),
                        sandbox: name.clone(),
                        kind: SessionKind::Exec,
                        service: None,
                        version: version.version,
                        snapshot: snapshot.id,
                        compiled: None,
                        pgid: None,
                        root: job_ref.clone(),
                        cgroup: None,
                        tracked: Vec::new(),
                        started_at: crate::model::now(),
                        ended_at: None,
                    };
                    Ok(engine.state.put_session(lock, &session)?)
                },
            )
            .unwrap()
    };
    let first = record(&engine);
    let (_, seen) = engine.update_plan(&name).unwrap();
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| Ok(engine.state.end_session(lock, first)?),
        )
        .unwrap();
    let second = record(&engine);
    let said = engine
        .update_runtime_confirmed(&alice(), &name, &seen, None)
        .unwrap_err()
        .to_string();
    assert!(said.contains(stale), "{said}");
    assert!(fake.stopped.borrow().is_empty());
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| Ok(engine.state.end_session(lock, second)?),
        )
        .unwrap();
    job.kill().unwrap();
    job.wait().unwrap();

    // Unchanged: the confirmed update runs.
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let (_, seen): (_, UpdateSeen) = engine.update_plan(&name).unwrap();
    let end = done(
        engine
            .update_runtime_confirmed(&alice(), &name, &seen, None)
            .unwrap(),
    );
    assert!(end.succeeded, "{end:?}");
    assert_eq!(spawned.get(), 1);
    assert_eq!(end.services, crate::engine::ServicesAfter::StartedAgain);
}

// What a runtime update leaves when its updater is not seen to end, or its
// process ends before its cleanup, and the repair obligation through a
// whole start or stop that cannot finish (ADR 0074, proposed). The
// survivors, the hidden output holder, the failed stops and the failed
// listings are each stood in at a seam the engine has (its member stop,
// the updater's start, the markers' folder, the audit log, the secrets
// folder), so each case is reached the same way at every run.

/// The mark an update leaves while it runs, or after it did not end.
fn running_mark(engine: &Engine) -> std::path::PathBuf {
    engine.layout.run_dir().join("home.update.running")
}

/// `text`, for a stand-in updater's script.
fn leaked(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}

/// The pid a test's program wrote to `path`, once it did.
fn pid_in(path: &std::path::Path) -> u32 {
    let begun = std::time::Instant::now();
    loop {
        if let Ok(text) = std::fs::read_to_string(path)
            && let Ok(pid) = text.trim().parse()
        {
            return pid;
        }
        assert!(
            begun.elapsed() < Duration::from_secs(10),
            "no pid in {path:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Sends KILL to `pid`, or to the group it leads when `group`.
fn kill(pid: u32, group: bool) {
    let target = match group {
        true => format!("-{pid}"),
        false => pid.to_string(),
    };
    let _ = std::process::Command::new("/bin/kill")
        .args(["-KILL", "--", &target])
        .status();
}

/// Waits until no process holds a marker in `markers`, the test's own
/// program ended: another test's program started at the moment one of this
/// test's took its marker may hold it a while too (`Marker::spawn`).
fn markers_let_go(markers: &std::path::Path) {
    let begun = std::time::Instant::now();
    while !crate::lifecycle::marker::every_holder(markers)
        .unwrap()
        .is_empty()
    {
        assert!(begun.elapsed() < Duration::from_secs(40), "still held");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The next update and a start, both refused while the mark of an update
/// that did not end is there, nothing changed.
fn refused_after_unended(engine: &Engine, name: &SandboxName) {
    for confirm in [Confirm::DryRun, Confirm::Yes] {
        let said = engine
            .update_runtime(&alice(), name, confirm)
            .unwrap_err()
            .to_string();
        assert!(
            said.contains("an earlier runtime update of sandbox home did not end"),
            "{said}"
        );
    }
    let said = engine
        .start_sandbox(&alice(), name)
        .unwrap_err()
        .to_string();
    assert!(
        said.contains("did not end") && said.contains("so the sandbox was not started"),
        "{said}"
    );
}

/// An update's process ended after it started its updater and before it
/// recorded its session (killed, or the host lost power): its mark stays,
/// no session names the updater, and the updater's own first process is
/// gone, but what it started, double-forked, holds the marker it started
/// with, never named. A `sandbox stop` ends every recorded session, finds
/// that marker held, and keeps the mark, saying which process holds it:
/// the next update and start are still refused. A stop that cannot look at
/// the markers keeps it too. Once nothing holds one, a stop clears it.
#[test]
fn a_stop_keeps_the_mark_while_an_unrecorded_updater_may_run() {
    let (dir, engine, _fake, name) = hermes_with_services();
    let running = running_mark(&engine);
    std::fs::create_dir_all(engine.layout.run_dir()).unwrap();
    std::fs::write(&running, "").unwrap();
    let markers = engine.markers(&name);
    let marker = crate::lifecycle::marker::Marker::new(&markers).unwrap();
    let pid_file = dir.path().join("updater.pid");
    let mut command = std::process::Command::new("/bin/sh");
    command
        .args(["-c", "(sleep 30 & echo $! > \"$0\") ; exit 0"])
        .arg(&pid_file)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let (mut child, started) = marker.spawn(&mut command).unwrap();
    // Its starter ended before it named the marker: nothing removes it.
    std::mem::forget(started);
    child.wait().unwrap();
    let updater = pid_in(&pid_file);

    let said = engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    kill(updater, false);
    assert!(
        said.contains("the mark of a runtime update of sandbox home that did not end stays, as processes no ended session accounts for still hold a marker"),
        "{said}"
    );
    assert!(said.contains(&updater.to_string()), "{said}");
    assert!(running.exists());
    assert_eq!(state_of(&engine, &name), SandboxState::Stopped);
    refused_after_unended(&engine, &name);

    // Markers that cannot be looked at tell nothing: the mark stays.
    markers_let_go(&markers);
    let aside = markers.with_extension("aside");
    std::fs::rename(&markers, &aside).unwrap();
    std::fs::write(&markers, "").unwrap();
    let said = engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    std::fs::remove_file(&markers).unwrap();
    std::fs::rename(&aside, &markers).unwrap();
    assert!(
        said.contains("whether its updater still runs could not be told"),
        "{said}"
    );
    assert!(running.exists());

    // Nothing holds a marker: the stop clears the mark.
    done(engine.stop_sandbox(&alice(), &name, Confirm::Yes).unwrap());
    assert!(!running.exists());
    assert!(matches!(
        engine.update_runtime(&alice(), &name, Confirm::DryRun),
        Ok(Planned::DryRun(_))
    ));
}

/// An updater command exits, and what it started survives TERM and KILL
/// (a member stop that cannot end it, stood in): its session is not taken
/// for ended. The update runs no other command, starts no service again,
/// keeps its mark and fails saying so, soon, however long the survivor
/// holds its output; the run is in the audit log as failed. The next
/// update and a start are refused while the mark remains. A stop ends
/// recorded sessions and clears the mark only if it can check the output.
#[test]
fn an_updater_whose_child_survives_runs_nothing_after_and_keeps_the_mark() {
    let (dir, engine, fake, name) = running_hermes("0.23.1");
    let mut engine = engine.with_stop_members(|cgroups, session, grace| match session.kind {
        SessionKind::Exec => Ok(crate::lifecycle::stop::Stopped::Survivors(Vec::new())),
        _ => crate::lifecycle::stop::stop(cgroups, session, grace),
    });
    let pid_file = dir.path().join("left.pid");
    let script = leaked(format!(
        "sleep 30 & echo $! > '{}'; exit 0",
        pid_file.display()
    ));
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, script, &spawned, |_| {});
    let runtime = TwoCommands(crate::runtime::adapter(RuntimeKind::Hermes));

    let begun = std::time::Instant::now();
    let said = engine
        .update_runtime_with(&alice(), &name, &runtime, Confirm::Yes)
        .unwrap_err()
        .to_string();
    let took = begun.elapsed();
    let left = pid_in(&pid_file);
    kill(left, false);
    assert!(took < Duration::from_secs(20), "{took:?}");
    assert!(said.contains("was not seen to end"), "{said}");
    assert!(said.contains("survived TERM and KILL"), "{said}");
    assert_eq!(spawned.get(), 1, "no other command started");
    assert!(fake.started.borrow().is_empty(), "no service started again");
    assert!(running_mark(&engine).exists());
    let (result, message) = last_update_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
    assert!(message.contains("not seen to end"), "{message}");
    refused_after_unended(&engine, &name);

    check_stop_after_output_released(&engine, &name);
    assert!(open_sessions(&engine, &name).is_empty());
}

/// Stands in an updater running `script` whose output a process outside
/// its session also holds (a `sleep` nothing of the session names, as one
/// that closed its marker would be): returned, for the test to end, with
/// how many updaters started. `then` runs once its session is recorded.
fn updater_with_hidden_output(
    engine: &mut Engine,
    script: &'static str,
    then: impl Fn() + 'static,
) -> (Rc<RefCell<Option<std::process::Child>>>, Rc<Cell<usize>>) {
    use std::os::unix::process::CommandExt;
    let hidden: Rc<RefCell<Option<std::process::Child>>> = Rc::new(RefCell::new(None));
    let (holder, spawned) = (Rc::clone(&hidden), Rc::new(Cell::new(0)));
    let count = Rc::clone(&spawned);
    engine.update_spawn = Some(Box::new(move |engine, lock, name, out, started| {
        count.set(count.get() + 1);
        let piped = || {
            out.try_clone().map_err(|e| Error::Session {
                what: format!("{e}"),
            })
        };
        let io = |e: std::io::Error| Error::Session {
            what: format!("{e}"),
        };
        let held = spawn_unmarked(
            std::process::Command::new("/bin/sleep")
                .arg("30")
                .stdin(std::process::Stdio::null())
                .stdout(piped()?)
                .stderr(std::process::Stdio::null())
                .process_group(0),
        )
        .map_err(io)?;
        *holder.borrow_mut() = Some(held);
        let child = spawn_unmarked(
            std::process::Command::new("/bin/sh")
                .args(["-c", script])
                .stdin(std::process::Stdio::null())
                .stdout(piped()?)
                .stderr(piped()?)
                .process_group(0),
        )
        .map_err(io)?;
        started.set(true);
        let session = stand_in_session(engine, lock, name, &child)?;
        then();
        Ok(Started {
            session,
            child,
            unreachable: None,
            prepared: (),
        })
    }));
    (hidden, spawned)
}

/// Ends the process [`updater_with_hidden_output`] hid, and returns its pid.
fn end_hidden(hidden: &Rc<RefCell<Option<std::process::Child>>>) -> u32 {
    let mut held = hidden.borrow_mut().take().expect("a hidden process");
    let pid = held.id();
    let _ = held.kill();
    let _ = held.wait();
    pid
}

/// The last finished `sandbox stop` audit entry's result and message.
fn last_stop_entry(engine: &Engine) -> (AuditResult, String) {
    let entry = engine
        .audit(None)
        .unwrap()
        .into_iter()
        .rfind(|e| e.intent.command == "sandbox stop")
        .expect("a sandbox stop entry");
    let finished = entry.finished.expect("finished");
    (finished.outcome.result, finished.outcome.message)
}

fn assert_output_lookup_unavailable(message: &str) {
    assert!(
        message.contains("whether a process still holds its updater's output could not be told")
            && message.contains("which processes hold pipe")
            && message.contains("cannot be looked at on this host"),
        "{message}"
    );
}

/// Linux can confirm the pipe is unheld. macOS keeps the mark even after
/// the test has ended every process holding the pipe.
fn check_stop_after_output_released(engine: &Engine, name: &SandboxName) {
    let stopped = engine.stop_sandbox(&alice(), name, Confirm::Yes);
    if cfg!(target_os = "macos") {
        assert_output_lookup_unavailable(&stopped.unwrap_err().to_string());
        assert!(running_mark(engine).exists());
        let (result, message) = last_stop_entry(engine);
        assert_eq!(result, AuditResult::Failed, "{message}");
        assert_output_lookup_unavailable(&message);
        refused_after_unended(engine, name);
    } else {
        done(stopped.unwrap());
        assert!(!running_mark(engine).exists());
    }
}

/// The number of the last audit entry, to look at those written after it.
fn last_seq(engine: &Engine) -> u64 {
    engine.audit(None).unwrap().last().map_or(0, |e| e.seq)
}

/// A stop that cancelled an update and failed, written after the entry
/// numbered `since`: one `sandbox stop` entry, failed, saying the update is
/// not confirmed ended and what the stop did before, never one that
/// succeeded; what it did is in one `sessions stop` entry of its own.
fn one_failed_whole_stop_since(engine: &Engine, since: u64) {
    let written: Vec<(String, AuditResult, String)> = engine
        .audit(None)
        .unwrap()
        .into_iter()
        .filter(|e| e.seq > since)
        .filter(|e| ["sandbox stop", "sessions stop"].contains(&e.intent.command.as_str()))
        .map(|e| {
            let finished = e.finished.expect("finished");
            (
                e.intent.command,
                finished.outcome.result,
                finished.outcome.message,
            )
        })
        .collect();
    let whole: Vec<_> = written.iter().filter(|e| e.0 == "sandbox stop").collect();
    assert_eq!(whole.len(), 1, "{written:?}");
    let (_, result, message) = whole[0];
    assert_eq!(*result, AuditResult::Failed, "{message}");
    assert!(message.contains("not confirmed ended"), "{message}");
    assert!(
        message.contains(
            "after stopping sandbox home: its services were removed and its sessions ended"
        ),
        "{message}"
    );
    let part: Vec<_> = written.iter().filter(|e| e.0 == "sessions stop").collect();
    assert_eq!(part.len(), 1, "{written:?}");
    assert_eq!(part[0].1, AuditResult::Ok, "{written:?}");
    assert!(
        part[0]
            .2
            .starts_with("for sandbox stop, which cancelled the runtime update that ran: "),
        "{written:?}"
    );
    // The whole stop's entry comes after what it did.
    let at = |command: &str| written.iter().position(|e| e.0 == command).unwrap();
    assert!(at("sessions stop") < at("sandbox stop"), "{written:?}");
}

/// An updater command exits and nothing of its session is seen to run, but
/// a process outside it still holds its output: one of its own that was
/// not seen, as nothing else has that pipe. The update does not wait on it
/// for good, nor takes the session for ended: it fails soon, runs no other
/// command, starts no service again and keeps its mark, which names that
/// output, and its session stays open. A `sandbox stop` ends that session
/// but fails while the output is held, its audit entry failed, and keeps
/// the mark: the next update and a start are still refused. Once nothing
/// holds it, a stop clears the mark on Linux and keeps it on macOS.
#[test]
fn an_updater_whose_output_a_hidden_process_holds_does_not_hang() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let (hidden, spawned) = updater_with_hidden_output(&mut engine, "exit 0", || {});
    let runtime = TwoCommands(crate::runtime::adapter(RuntimeKind::Hermes));

    let begun = std::time::Instant::now();
    let said = engine
        .update_runtime_with(&alice(), &name, &runtime, Confirm::Yes)
        .unwrap_err()
        .to_string();
    let took = begun.elapsed();
    assert!(took < Duration::from_secs(20), "{took:?}");
    assert!(said.contains("a process still held its output"), "{said}");
    assert!(said.contains("was not seen to end"), "{said}");
    assert_eq!(spawned.get(), 1, "no other command started");
    assert!(fake.started.borrow().is_empty(), "no service started again");
    assert!(
        std::fs::read_to_string(running_mark(&engine))
            .unwrap()
            .contains("output pipe:["),
        "the mark names the updater's output"
    );
    assert!(
        engine
            .state
            .sessions(&name, true)
            .unwrap()
            .iter()
            .any(|s| s.kind == SessionKind::Exec),
        "its session stays open"
    );
    refused_after_unended(&engine, &name);

    let held = hidden
        .borrow()
        .as_ref()
        .map(std::process::Child::id)
        .unwrap();
    let said = engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    if cfg!(target_os = "macos") {
        assert_output_lookup_unavailable(&said);
    } else {
        assert!(
            said.contains("processes still hold its updater's output")
                && said.contains(&held.to_string()),
            "{said}"
        );
    }
    assert!(running_mark(&engine).exists());
    let (result, message) = last_stop_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
    refused_after_unended(&engine, &name);

    end_hidden(&hidden);
    check_stop_after_output_released(&engine, &name);
    assert!(open_sessions(&engine, &name).is_empty());
}

/// The root folder of the test's engine, for a second engine on it.
fn root_of(dir: &TempDir) -> std::path::PathBuf {
    dir.path().join(Root::usual().leaf)
}

/// A `sandbox stop` of sandbox `home` from another command (a second
/// engine on the folder at `root`, on another thread, as another process
/// would be), begun at a step of an update and returned once it recorded
/// the sandbox stopped, its sessions ended, while it waits for the update
/// it cancelled to end.
fn stop_from_another_command(
    engine: &Engine,
    root: std::path::PathBuf,
) -> std::thread::JoinHandle<std::result::Result<(), String>> {
    let stopper = std::thread::spawn(move || {
        let other = engine_on(
            vec![Box::new(FakeBackend::available(BackendKind::Seatbelt))],
            Layout::at(root),
        )
        .with_services(Box::new(Rc::new(FakeServices::default())));
        let name: SandboxName = "home".parse().unwrap();
        other
            .stop_sandbox(&alice(), &name, Confirm::Yes)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    let name: SandboxName = "home".parse().unwrap();
    let begun = std::time::Instant::now();
    while state_of(engine, &name) != SandboxState::Stopped && !stopper.is_finished() {
        assert!(begun.elapsed() < Duration::from_secs(20), "no stop");
        std::thread::sleep(Duration::from_millis(20));
    }
    stopper
}

/// A `sandbox stop` from another command while the updater runs, its output
/// also held by a process its session does not name: the stop cancels the
/// update and ends the updater's session, then waits for the update to end
/// and fails, its audit entry failed, as the update's mark stays while that
/// output is held. It never says the sandbox stopped while that is not
/// confirmed. Once nothing holds it, a stop clears the mark on Linux
/// and keeps it on macOS.
#[test]
fn a_stop_that_cancels_an_update_whose_output_stays_held_fails() {
    let (dir, mut engine, fake, name) = running_hermes("0.23.1");
    let (tell, recorded) = std::sync::mpsc::channel::<()>();
    let (hidden, spawned) = updater_with_hidden_output(&mut engine, "exec sleep 30", move || {
        tell.send(()).unwrap();
    });
    let root = root_of(&dir);
    let since = last_seq(&engine);
    // Once the updater's session is recorded, as it runs.
    let stopper = std::thread::spawn(move || {
        recorded.recv().unwrap();
        let other = engine_on(
            vec![Box::new(FakeBackend::available(BackendKind::Seatbelt))],
            Layout::at(root),
        )
        .with_services(Box::new(Rc::new(FakeServices::default())));
        let name: SandboxName = "home".parse().unwrap();
        other
            .stop_sandbox(&alice(), &name, Confirm::Yes)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    let stopped = stopper.join().unwrap();
    assert!(said.contains("was not seen to end"), "{said}");
    assert_eq!(spawned.get(), 1);
    assert!(fake.started.borrow().is_empty(), "nothing started again");
    let stopped = stopped.unwrap_err();
    if cfg!(target_os = "macos") {
        assert_output_lookup_unavailable(&stopped);
    } else {
        assert!(
            stopped.contains("processes still hold its updater's output"),
            "{stopped}"
        );
    }
    assert!(running_mark(&engine).exists());
    one_failed_whole_stop_since(&engine, since);
    assert_eq!(state_of(&engine, &name), SandboxState::Stopped);
    refused_after_unended(&engine, &name);

    end_hidden(&hidden);
    check_stop_after_output_released(&engine, &name);
}

/// A `sandbox stop` that cancels an update whose end it cannot see (the
/// update waits on this thread, at its first command, while the stop runs
/// there): it ends what runs, then waits for the update for its time and
/// fails, saying the cancellation is not confirmed, its own audit entry
/// failed; it never reports success meanwhile. Once the update ended, a
/// stop succeeds.
#[test]
fn a_stop_that_cannot_see_the_update_it_cancelled_end_fails() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let said = Rc::new(RefCell::new(String::new()));
    let seen = Rc::clone(&said);
    at_each_step(&mut engine, move |engine, at| {
        if at == UpdateAt::Command(0) {
            let name: SandboxName = "home".parse().unwrap();
            let since = last_seq(engine);
            *seen.borrow_mut() = engine
                .stop_sandbox(&alice(), &name, Confirm::Yes)
                .unwrap_err()
                .to_string();
            one_failed_whole_stop_since(engine, since);
        }
    });

    let cancelled = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    assert!(
        said.borrow()
            .contains("that this stop cancelled had not ended 8 seconds later, so whether it stopped could not be confirmed"),
        "{}",
        said.borrow()
    );
    assert!(
        cancelled.contains("cancelled its runtime update"),
        "{cancelled}"
    );
    assert_eq!(spawned.get(), 0, "no updater started");
    assert!(fake.started.borrow().is_empty(), "nothing started again");

    engine.update_at = None;
    done(engine.stop_sandbox(&alice(), &name, Confirm::Yes).unwrap());
    assert!(!running_mark(&engine).exists());
    assert_eq!(state_of(&engine, &name), SandboxState::Stopped);
}

/// The updater is past its time limit, and its members cannot be stopped
/// (a member stop that fails, stood in), while it still runs and holds its
/// output. The update does not hang on that output: it records the session
/// as not ended, runs no other command, starts no service again, keeps its
/// mark and fails saying so.
#[test]
fn an_updater_that_cannot_be_stopped_at_its_limit_does_not_hang() {
    let (_dir, engine, fake, name) = running_hermes("0.23.1");
    let mut engine = engine.with_stop_members(|cgroups, session, grace| match session.kind {
        SessionKind::Exec => Err(crate::lifecycle::process::PsError::new("ps failed")),
        _ => crate::lifecycle::stop::stop(cgroups, session, grace),
    });
    let spawned = Rc::new(Cell::new(0));
    let group = Rc::new(Cell::new(0));
    let seen = Rc::clone(&group);
    stand_in_updater(&mut engine, "exec sleep 30", &spawned, move |pid| {
        seen.set(pid)
    });
    let runtime = TwoCommands(crate::runtime::adapter(RuntimeKind::Hermes));

    let begun = std::time::Instant::now();
    let said = engine
        .update_runtime_limited(
            &alice(),
            &name,
            &runtime,
            Confirm::Yes,
            Some(Duration::from_secs(1)),
        )
        .unwrap_err()
        .to_string();
    let took = begun.elapsed();
    kill(group.get(), true);
    assert!(took < Duration::from_secs(20), "{took:?}");
    assert!(said.contains("could not stop the members"), "{said}");
    assert!(said.contains("was not seen to end"), "{said}");
    assert_eq!(spawned.get(), 1, "no other command started");
    assert!(fake.started.borrow().is_empty(), "no service started again");
    assert!(running_mark(&engine).exists());
    assert!(
        engine
            .state
            .sessions(&name, true)
            .unwrap()
            .iter()
            .any(|s| s.kind == SessionKind::Exec),
        "its session stays open"
    );
    refused_after_unended(&engine, &name);
}

/// The updater exits, and what it left running cannot be looked at (the
/// sandbox's markers' folder unreadable, stood in): nothing shows it ended,
/// so the update runs no other command, starts no service again and keeps
/// its mark.
#[test]
fn an_updater_whose_leftovers_cannot_be_looked_at_keeps_the_mark() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let markers = engine.markers(&name);
    let trap = markers.clone();
    at_each_step(&mut engine, move |_, at| {
        if at == UpdateAt::Command(0) {
            let _ = std::fs::remove_dir_all(&trap);
            std::fs::create_dir_all(trap.parent().unwrap()).unwrap();
            std::fs::write(&trap, "").unwrap();
        }
    });
    let runtime = TwoCommands(crate::runtime::adapter(RuntimeKind::Hermes));

    let said = engine
        .update_runtime_with(&alice(), &name, &runtime, Confirm::Yes)
        .unwrap_err()
        .to_string();
    std::fs::remove_file(&markers).unwrap();
    assert!(said.contains("could not be looked at"), "{said}");
    assert!(said.contains("was not seen to end"), "{said}");
    assert_eq!(spawned.get(), 1, "no other command started");
    assert!(fake.started.borrow().is_empty(), "no service started again");
    assert!(running_mark(&engine).exists());

    engine.update_at = None;
    check_stop_after_output_released(&engine, &name);
}

/// A `sandbox stop` that takes the lifecycle turn just before step 9 of an
/// update whose updater succeeded cancels the update: step 9 starts
/// nothing, and the result and the run's audit entry say it was cancelled,
/// not that it succeeded, so the command fails.
#[test]
fn a_stop_at_step_nine_cancels_the_update_and_its_result_says_so() {
    let (dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let stopper = stop_at(&mut engine, &dir, UpdateAt::Reconcile);

    let end = done(
        engine
            .update_runtime(&alice(), &name, Confirm::Yes)
            .unwrap(),
    );
    stop_ended(&stopper).unwrap();
    assert!(end.succeeded && end.cancelled, "{end:?}");
    assert_eq!(end.services, crate::engine::ServicesAfter::NotInstalled);
    assert!(fake.started.borrow().is_empty(), "nothing started again");
    assert_eq!(state_of(&engine, &name), SandboxState::Stopped);
    let (result, message) = last_update_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
    assert!(
        message.contains("cancelled by a `sandbox stop`"),
        "{message}"
    );
    assert!(!running_mark(&engine).exists());
}

/// Records `name` as awaiting a whole start, as a put-back after a failed
/// step 6 leaves it.
fn await_repair(engine: &Engine, name: &SandboxName) {
    let repair = crate::engine::service::not_all_put_back("start failed: x");
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let mut record = engine.state.get(name)?.unwrap();
                record.state = repair.clone();
                Ok(engine.state.put(lock, &record)?)
            },
        )
        .unwrap();
}

/// A repair obligation holds through a whole start whose installs the
/// manager took but whose audit entry cannot be closed (its undo removing
/// them), through a stop whose audit entry cannot be closed, and through a
/// stop whose secrets folder cannot be removed: each fails, and every
/// update is still refused. A stop that succeeds records it stopped.
#[test]
fn a_repair_obligation_holds_when_a_whole_start_or_stop_cannot_finish() {
    let (_dir, mut engine, _fake, name) = hermes_with_services();
    await_repair(&engine, &name);
    let refused = |engine: &Engine| {
        awaiting_repair(engine, &name);
        let said = engine
            .update_runtime(&alice(), &name, Confirm::DryRun)
            .unwrap_err()
            .to_string();
        assert!(said.contains("services it ran are not all back"), "{said}");
    };

    refusing_entry(&mut engine, "sandbox start").set(true);
    engine.start_sandbox(&alice(), &name).unwrap_err();
    assert!(
        engine.installed_labels(&name).unwrap().is_empty(),
        "its undo removed what it installed"
    );
    refused(&engine);

    refusing_entry(&mut engine, "sandbox stop").set(true);
    engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .unwrap_err();
    refused(&engine);

    let secrets = engine.layout.sandbox_secrets_dir(name.as_str());
    let _ = std::fs::remove_dir_all(&secrets);
    std::fs::create_dir_all(secrets.parent().unwrap()).unwrap();
    std::fs::write(&secrets, "").unwrap();
    let said = engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    std::fs::remove_file(&secrets).unwrap();
    assert!(said.contains(&secrets.display().to_string()), "{said}");
    refused(&engine);

    done(engine.stop_sandbox(&alice(), &name, Confirm::Yes).unwrap());
    assert_eq!(state_of(&engine, &name), SandboxState::Stopped);
}

/// A sandbox whose namespace holder alone is installed, as its first
/// session installs it: the update's plan says it stops that namespace
/// holder, which step 6 does, running or stopped, never that it stops no
/// service.
#[test]
fn an_update_plan_says_it_stops_a_namespace_holder_installed_alone() {
    use crate::backend::fake::FakeHolder;
    let backend = FakeBackend::available(BackendKind::Bubblewrap)
        .with_namespace_holder(FakeHolder::default());
    let (_dir, engine, fake, name) = sandbox_with_services_on(backend, Some(RuntimeKind::Hermes));
    engine.start_sandbox(&alice(), &name).unwrap();
    let holder = engine.label(&name, Unit::Holder).unwrap();
    fake.started.borrow_mut().retain(|u| u.label == holder);
    assert_eq!(engine.installed_labels(&name).unwrap(), vec![holder]);
    let said = |engine: &Engine| {
        let (plan, _) = engine.update_plan(&name).unwrap();
        assert!(
            !plan.changes.iter().any(|c| c.contains("stop no service")),
            "{plan:?}"
        );
        plan.changes
    };
    assert!(said(&engine).iter().any(|c| c.starts_with(
        "stop the namespace holder of sandbox home, whose network namespace its sessions join"
    )),);
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let mut record = engine.state.get(&name)?.unwrap();
                record.state = SandboxState::Stopped;
                Ok(engine.state.put(lock, &record)?)
            },
        )
        .unwrap();
    assert!(
        said(&engine)
            .iter()
            .any(|c| c.starts_with("stop the namespace holder of sandbox home, still installed")),
    );
}

/// The plan shown names the active policy version the updater runs under:
/// a policy applied between the question and the answer refuses the
/// confirmed update, with nothing stopped.
#[test]
fn a_confirmed_update_refuses_a_policy_applied_since_its_plan() {
    let (_dir, engine, fake, name) = hermes_with_services();
    let (plan, seen) = engine.update_plan(&name).unwrap();
    let before = engine.policy(&name).unwrap().version.version;
    assert!(
        plan.changes
            .iter()
            .any(|c| c.contains(&format!("under its active policy (v{before})"))),
        "{plan:?}"
    );
    done(
        engine
            .policy_allow(&alice(), &name, "example.org", Confirm::Yes)
            .unwrap(),
    );
    assert_ne!(engine.policy(&name).unwrap().version.version, before);
    let said = engine
        .update_runtime_confirmed(&alice(), &name, &seen, None)
        .unwrap_err()
        .to_string();
    assert!(
        said.contains("changed after the update's plan was shown"),
        "{said}"
    );
    assert!(fake.stopped.borrow().is_empty());
}

/// A policy change put in force after the update's last look and before
/// its updater starts (it takes the state lock, not the lifecycle turn):
/// the updater does not start under a policy the update was not asked
/// under. The update fails saying so, puts the services back as for any
/// updater that did not run, and ends: its mark goes.
#[test]
fn a_policy_put_in_force_during_an_update_starts_no_updater_under_it() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    let before = engine.policy(&name).unwrap().version.version;
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    at_each_step(&mut engine, |engine, at| {
        if at == UpdateAt::Command(0) {
            let name: SandboxName = "home".parse().unwrap();
            done(
                engine
                    .policy_allow(&alice(), &name, "example.org", Confirm::Yes)
                    .unwrap(),
            );
        }
    });

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    let now = engine.policy(&name).unwrap().version.version;
    assert_ne!(now, before);
    assert!(
        said.contains(&format!(
            "policy v{now} of sandbox home went in force after its runtime update began under v{before}, so the updater did not start"
        )),
        "{said}"
    );
    assert_eq!(spawned.get(), 0, "no updater started");
    let (result, message) = last_update_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
    assert_eq!(units_of(&fake, &gateway).len(), 1, "put back");
    assert_eq!(units_of(&fake, &proxy).len(), 1, "put back");
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
    assert!(!running_mark(&engine).exists());
}

/// The updater's program started and its session could not be recorded
/// (stood in: the start ends the program, as `start_session` ends it, and
/// fails). What it started still holds its output: the update does not
/// take it for ended, runs no other command, puts no service back, keeps
/// its mark and fails; a `sandbox stop` keeps the mark while that output is
/// held. Then, with nothing left of it, the update still keeps its mark,
/// as nothing (no scope here) shows that all it started ended, and a stop
/// that finds nothing holding its output or a marker clears it on Linux.
/// On macOS, stop cannot check the pipe and keeps the mark.
#[test]
fn an_updater_started_but_not_recorded_keeps_the_mark_and_starts_nothing() {
    use std::os::unix::process::CommandExt;
    let (dir, mut engine, fake, name) = running_hermes("0.23.1");
    let pid_file = dir.path().join("left.pid");
    let leaving = leaked(format!(
        "sleep 30 & echo $! > '{}'; exit 0",
        pid_file.display()
    ));
    let leave = Rc::new(Cell::new(true));
    let spawned = Rc::new(Cell::new(0));
    let (count, leaves, pids) = (Rc::clone(&spawned), Rc::clone(&leave), pid_file.clone());
    engine.update_spawn = Some(Box::new(move |_, _, _, out, started| {
        count.set(count.get() + 1);
        let piped = || {
            out.try_clone().map_err(|e| Error::Session {
                what: format!("{e}"),
            })
        };
        let script = match leaves.get() {
            true => leaving,
            false => "exit 0",
        };
        let mut child = spawn_unmarked(
            std::process::Command::new("/bin/sh")
                .args(["-c", script])
                .stdin(std::process::Stdio::null())
                .stdout(piped()?)
                .stderr(piped()?)
                .process_group(0),
        )
        .map_err(|e| Error::Session {
            what: format!("{e}"),
        })?;
        started.set(true);
        if leaves.get() {
            pid_in(&pids);
        }
        let _ = child.kill();
        let _ = child.wait();
        Err(Error::Session {
            what: "cannot record the updater's session (stood in)".to_owned(),
        })
    }));

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    let left = pid_in(&pid_file);
    assert!(
        said.contains("cannot record the updater's session"),
        "{said}"
    );
    assert!(said.contains("was not seen to end"), "{said}");
    assert!(said.contains("a process still held its output"), "{said}");
    assert_eq!(spawned.get(), 1);
    assert!(fake.started.borrow().is_empty(), "no service put back");
    assert!(running_mark(&engine).exists());
    let (result, message) = last_update_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
    refused_after_unended(&engine, &name);
    let said = engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    if cfg!(target_os = "macos") {
        assert_output_lookup_unavailable(&said);
    } else {
        assert!(
            said.contains("processes still hold its updater's output")
                && said.contains(&left.to_string()),
            "{said}"
        );
    }
    assert!(running_mark(&engine).exists());
    let (result, message) = last_stop_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");

    kill(left, false);
    let begun = std::time::Instant::now();
    while crate::lifecycle::process::reference(left)
        .unwrap()
        .is_some()
    {
        assert!(
            begun.elapsed() < Duration::from_secs(10),
            "{left} still runs"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    check_stop_after_output_released(&engine, &name);
    if cfg!(target_os = "macos") {
        // The test has verified the survivor exited. Remove the retained
        // mark to exercise a second update with no surviving process.
        std::fs::remove_file(running_mark(&engine)).unwrap();
    }

    // Nothing of it left, and still not seen to have ended whole.
    leave.set(false);
    engine.start_sandbox(&alice(), &name).unwrap();
    fake.started.borrow_mut().clear();
    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    assert!(
        said.contains("whether all it started ended too could not be told"),
        "{said}"
    );
    assert!(fake.started.borrow().is_empty(), "no service put back");
    assert!(running_mark(&engine).exists());
    check_stop_after_output_released(&engine, &name);
}

/// A sandbox awaiting a whole start, with the mark of an update that did
/// not end, whose updater a process may still be (it holds a marker of the
/// sandbox, never named): the stop fails, its own audit entry failed, and
/// the repair obligation stays, so the next update is still refused. Once
/// nothing holds a marker, a stop records it stopped and clears the mark.
#[test]
fn a_stop_that_keeps_an_update_mark_repairs_nothing_and_says_it_failed() {
    let (_dir, engine, _fake, name) = hermes_with_services();
    await_repair(&engine, &name);
    let running = running_mark(&engine);
    std::fs::create_dir_all(engine.layout.run_dir()).unwrap();
    std::fs::write(&running, "").unwrap();
    let markers = engine.markers(&name);
    let marker = crate::lifecycle::marker::Marker::new(&markers).unwrap();
    let mut command = std::process::Command::new("/bin/sleep");
    command
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let (mut holder, started) = marker.spawn(&mut command).unwrap();
    started.keep();

    let said = engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    let pid = holder.id();
    let _ = holder.kill();
    let _ = holder.wait();
    assert!(
        said.contains("still hold a marker") && said.contains(&pid.to_string()),
        "{said}"
    );
    awaiting_repair(&engine, &name);
    let (result, message) = last_stop_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
    assert!(message.contains("did not end stays"), "{message}");
    assert!(running.exists());

    markers_let_go(&markers);
    done(engine.stop_sandbox(&alice(), &name, Confirm::Yes).unwrap());
    assert_eq!(state_of(&engine, &name), SandboxState::Stopped);
    assert!(!running.exists());
}

/// Runtime services paused around an agent's command are not installed
/// again while a runtime update did not end (its mark there): they would
/// run beside its updater. The resume fails saying so, nothing installed.
#[test]
fn paused_runtime_services_stay_down_while_an_update_did_not_end() {
    let (_dir, engine, fake, name) = running_hermes("0.23.1");
    let paused = engine.pause_runtime(&alice(), &name, "for a test").unwrap();
    std::fs::write(running_mark(&engine), "").unwrap();
    fake.started.borrow_mut().clear();
    let said = engine
        .resume_runtime(&alice(), &name, paused)
        .unwrap_err()
        .to_string();
    assert!(
        said.contains(
            "not installed again, as a runtime update of sandbox home runs or did not end"
        ),
        "{said}"
    );
    assert!(fake.started.borrow().is_empty());
}

/// A host pause's `sandbox resume` installs nothing while a runtime update
/// did not end (its mark there), as an agent's resume does not: the gateway
/// would run beside its updater. The resume of that sandbox fails asking to
/// run it again, the pause record keeps the gateway owed, and the resume run
/// again once no update runs installs it.
#[test]
fn a_host_resume_installs_nothing_while_an_update_did_not_end() {
    let (_dir, engine, fake, name) = running_hermes("0.23.1");
    let gateway = engine.label(&name, Unit::Runtime(GATEWAY)).unwrap();
    let scope = || crate::engine::PauseScope::Names(vec!["home".parse().unwrap()]);
    let paused = engine.pause_sandboxes(&alice(), scope(), None).unwrap();
    assert!(!paused.any_failed(), "{paused:?}");
    assert!(!engine.installed_labels(&name).unwrap().contains(&gateway));
    std::fs::write(running_mark(&engine), "").unwrap();

    let refused = engine.resume_sandboxes(&alice(), scope(), None).unwrap();
    assert!(refused.any_failed(), "{refused:?}");
    let said = refused.sandboxes[0].error.clone().unwrap_or_default();
    assert!(
        said.contains("a runtime update of sandbox home runs or did not end")
            && said.contains("Run `enclos sandbox resume home` to try again"),
        "{said}"
    );
    assert!(units_of(&fake, &gateway).is_empty(), "nothing installed");

    std::fs::remove_file(running_mark(&engine)).unwrap();
    let resumed = engine.resume_sandboxes(&alice(), scope(), None).unwrap();
    assert!(!resumed.any_failed(), "{resumed:?}");
    assert!(engine.installed_labels(&name).unwrap().contains(&gateway));
}

/// A host pause recorded before a runtime update keeps the gateway down
/// through it (ADR 0079): the update succeeds, its step 9 installs the
/// sandbox's other services and not the gateway, which stays owed to the
/// pause, and `sandbox resume` installs it.
#[test]
fn a_host_pause_recorded_before_an_update_keeps_the_gateway_down_after_it() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let paused = engine
        .pause_sandboxes(&alice(), crate::engine::PauseScope::All, None)
        .unwrap();
    assert!(!paused.any_failed(), "{paused:?}");
    let kept = engine.installed_labels(&name).unwrap();
    assert!(
        !kept.contains(&gateway) && kept.contains(&proxy),
        "{kept:?}"
    );
    let gateway_installs = units_of(&fake, &gateway).len();

    let end = done(
        engine
            .update_runtime(&alice(), &name, Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(spawned.get(), 1);
    assert!(end.succeeded && !end.cancelled, "{end:?}");
    assert_eq!(end.services, crate::engine::ServicesAfter::StartedAgain);
    let installed = engine.installed_labels(&name).unwrap();
    assert!(
        !installed.contains(&gateway) && installed.contains(&proxy),
        "{installed:?} {end:?}"
    );
    assert_eq!(
        units_of(&fake, &gateway).len(),
        gateway_installs,
        "gateway not installed"
    );
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
    assert!(engine.read_host_pause().in_force());
    assert!(
        engine
            .read_sandbox_pause(&engine.record(&name).unwrap())
            .is_paused()
    );

    let resumed = engine
        .resume_sandboxes(&alice(), crate::engine::PauseScope::All, None)
        .unwrap();
    assert!(!resumed.any_failed(), "{resumed:?}");
    assert!(engine.installed_labels(&name).unwrap().contains(&gateway));
}

/// A pause asked between step 6 and step 9 of a runtime update, when the
/// sandbox has no runtime service installed, is neither refused nor lost: its
/// coverage is recorded, a sandbox pause included, and step 9 then starts
/// the sandbox's other services and keeps the gateway down, owed to that
/// pause, for `sandbox resume` to install.
#[test]
fn a_pause_asked_while_an_update_runs_is_recorded_and_honoured() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let asked = Rc::new(RefCell::new(Vec::new()));
    let said = Rc::clone(&asked);
    at_each_step(&mut engine, move |engine, at| {
        if at != UpdateAt::Command(0) {
            return;
        }
        let home = || crate::engine::PauseScope::Names(vec!["home".parse().unwrap()]);
        for scope in [home(), crate::engine::PauseScope::All] {
            said.borrow_mut().push(
                engine
                    .pause_sandboxes(&alice(), scope, None)
                    .map(|_| ())
                    .map_err(|e| e.to_string()),
            );
        }
    });

    let end = done(
        engine
            .update_runtime(&alice(), &name, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.succeeded && !end.cancelled, "{end:?}");
    let asked = asked.borrow();
    assert_eq!(asked.len(), 2);
    for said in asked.iter() {
        assert!(said.is_ok(), "{said:?}");
    }
    let installed = engine.installed_labels(&name).unwrap();
    assert!(
        !installed.contains(&gateway) && installed.contains(&proxy),
        "{installed:?} {end:?}"
    );
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
    assert!(engine.read_host_pause().in_force());
    let row = engine.state.sandbox_pause(&name).unwrap().unwrap();
    assert!(
        row.released.is_none() && row.labels.contains(&gateway.to_string()),
        "owed: {row:?}"
    );

    let resumed = engine
        .resume_sandboxes(&alice(), crate::engine::PauseScope::All, None)
        .unwrap();
    assert!(!resumed.any_failed(), "{resumed:?}");
    assert!(engine.installed_labels(&name).unwrap().contains(&gateway));
    assert_eq!(units_of(&fake, &gateway).len(), 1);
}

/// An agent's command paused the gateway after the update looked at the
/// sandbox and before step 6 listed its services, and its resume ran while
/// the updater did, refused. The update succeeds, and its step 9 starts the
/// sandbox's services as a whole, the paused gateway with them, though the
/// update's own listing before step 6 did not have it: no service is left
/// down by the refused resume.
#[test]
fn paused_runtime_services_are_back_after_an_overlapping_update_succeeds() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let paused = Rc::new(RefCell::new(None));
    let refused = Rc::new(RefCell::new(String::new()));
    let (kept, said) = (Rc::clone(&paused), Rc::clone(&refused));
    at_each_step(&mut engine, move |engine, at| {
        let name: SandboxName = "home".parse().unwrap();
        match at {
            UpdateAt::Ready => {
                let gone = engine.pause_runtime(&alice(), &name, "for a test").unwrap();
                *kept.borrow_mut() = Some(gone);
            }
            UpdateAt::Command(0) => {
                let gone = kept.borrow_mut().take().expect("paused");
                *said.borrow_mut() = engine
                    .resume_runtime(&alice(), &name, gone)
                    .unwrap_err()
                    .to_string();
            }
            _ => {}
        }
    });

    let end = done(
        engine
            .update_runtime(&alice(), &name, Confirm::Yes)
            .unwrap(),
    );
    assert!(
        refused
            .borrow()
            .contains("not installed again, as a runtime update of sandbox home runs"),
        "{}",
        refused.borrow()
    );
    assert_eq!(spawned.get(), 1);
    assert!(end.succeeded && !end.cancelled, "{end:?}");
    assert_eq!(end.services, crate::engine::ServicesAfter::StartedAgain);
    let installed = engine.installed_labels(&name).unwrap();
    assert!(
        installed.contains(&gateway) && installed.contains(&proxy),
        "{installed:?}"
    );
    assert_eq!(units_of(&fake, &gateway).len(), 1);
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
    assert!(!running_mark(&engine).exists());
}

/// A `sandbox stop` cancels an update whose step 9 then takes the lifecycle
/// turn and does not end in it (held there until the stop gave up, as an
/// update stalled in it would be). The stop's wait bounds taking that turn
/// too: it fails within its wait, saying the cancellation is not confirmed,
/// its one `sandbox stop` entry failed, rather than waiting on the turn,
/// or succeeding once the update ended past it. Once the update ended, a
/// stop succeeds.
#[test]
fn a_stop_whose_cancelled_update_keeps_the_lifecycle_turn_fails_within_its_wait() {
    let (dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let root = root_of(&dir);
    let since = last_seq(&engine);
    type Stopper = (
        std::time::Instant,
        std::thread::JoinHandle<std::result::Result<(), String>>,
    );
    let stopper: Rc<RefCell<Option<Stopper>>> = Rc::new(RefCell::new(None));
    let took = Rc::new(Cell::new(None));
    let (kept, seen) = (Rc::clone(&stopper), Rc::clone(&took));
    at_each_step(&mut engine, move |engine, at| match at {
        UpdateAt::Command(0) => {
            let begun = std::time::Instant::now();
            *kept.borrow_mut() = Some((begun, stop_from_another_command(engine, root.clone())));
        }
        UpdateAt::InTurn => {
            let begun = std::time::Instant::now();
            loop {
                if let Some((stopped, stop)) = kept.borrow().as_ref()
                    && stop.is_finished()
                {
                    seen.set(Some(stopped.elapsed()));
                    break;
                }
                assert!(
                    begun.elapsed() < Duration::from_secs(25),
                    "the stop waited on the lifecycle turn"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        _ => {}
    });

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    let (_, stop) = stopper.borrow_mut().take().expect("a stop ran");
    let stopped = stop.join().unwrap().unwrap_err();
    let took = took
        .get()
        .expect("step 9 held the turn until the stop ended");
    assert!(
        took < crate::engine::holder::CANCEL_WAIT + Duration::from_secs(4),
        "{took:?}"
    );
    assert!(
        stopped.contains(
            "that this stop cancelled had not ended 8 seconds later, so whether it stopped could not be confirmed"
        ),
        "{stopped}"
    );
    assert!(said.contains("cancelled its runtime update"), "{said}");
    assert_eq!(spawned.get(), 0, "no updater started");
    assert!(fake.started.borrow().is_empty(), "nothing started again");
    one_failed_whole_stop_since(&engine, since);

    engine.update_at = None;
    done(engine.stop_sandbox(&alice(), &name, Confirm::Yes).unwrap());
    assert_eq!(state_of(&engine, &name), SandboxState::Stopped);
}

/// A `sandbox stop` of sandbox `home` from another command, as
/// [`stop_from_another_command`], its engine `made` from the usual one,
/// returned once `until` holds of `engine` or the stop ended.
fn stop_from_another_engine(
    engine: &Engine,
    root: std::path::PathBuf,
    made: fn(Engine) -> Engine,
    until: impl Fn(&Engine) -> bool,
) -> std::thread::JoinHandle<std::result::Result<(), String>> {
    let stopper = std::thread::spawn(move || {
        let other = made(
            engine_on(
                vec![Box::new(FakeBackend::available(BackendKind::Seatbelt))],
                Layout::at(root),
            )
            .with_services(Box::new(Rc::new(FakeServices::default()))),
        );
        let name: SandboxName = "home".parse().unwrap();
        other
            .stop_sandbox(&alice(), &name, Confirm::Yes)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    let begun = std::time::Instant::now();
    while !until(engine) && !stopper.is_finished() {
        assert!(begun.elapsed() < Duration::from_secs(20), "no stop");
        std::thread::sleep(Duration::from_millis(20));
    }
    stopper
}

/// The `sandbox stop` and `sessions stop` entries written after the entry
/// numbered `since`: command, result and message.
fn stop_entries_since(engine: &Engine, since: u64) -> Vec<(String, AuditResult, String)> {
    engine
        .audit(None)
        .unwrap()
        .into_iter()
        .filter(|e| e.seq > since)
        .filter(|e| ["sandbox stop", "sessions stop"].contains(&e.intent.command.as_str()))
        .map(|e| {
            let finished = e.finished.expect("finished");
            (
                e.intent.command,
                finished.outcome.result,
                finished.outcome.message,
            )
        })
        .collect()
}

/// Whether a `sessions stop` entry written after the entry numbered `since`
/// is finished: for a test polling while another command writes it, which
/// may be seen between its begin and its finish.
fn sessions_stop_finished_since(engine: &Engine, since: u64) -> bool {
    engine
        .audit(None)
        .unwrap()
        .into_iter()
        .any(|e| e.seq > since && e.intent.command == "sessions stop" && e.finished.is_some())
}

/// A `sandbox stop` from another command cancels an update before its
/// updater starts, and a session open then leaves members running: its
/// program is gone, and what it left in the group made for it is only
/// counted, never signalled. The update ends, and the stop sees it end with
/// no mark left, but the stop is not whole: its one `sandbox stop` entry is
/// failed, saying what survived, never a success.
#[test]
fn a_stop_that_cancels_an_update_and_leaves_survivors_records_a_failed_stop() {
    use std::io::{BufRead, Write};
    use std::os::unix::process::CommandExt;
    let (dir, mut engine, _fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let root = root_of(&dir);
    let since = last_seq(&engine);
    let stopper: StopRunning = Rc::new(RefCell::new(None));
    let group = Rc::new(Cell::new(0));
    let (kept, led) = (Rc::clone(&stopper), Rc::clone(&group));
    at_each_step(&mut engine, move |engine, at| {
        if at != UpdateAt::Command(0) {
            return;
        }
        let name: SandboxName = "home".parse().unwrap();
        // A session opened after step 6, whose program leaves a process in
        // its group and exits once recorded.
        let mut child = spawn_unmarked(
            std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    "sleep 30 </dev/null >/dev/null 2>&1 & echo $!; read _",
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .process_group(0),
        )
        .unwrap();
        led.set(child.id());
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert!(line.trim().parse::<u32>().is_ok(), "{line}");
        {
            let lock = engine.state.lock().unwrap();
            stand_in_session(engine, &lock, &name, &child).unwrap();
        }
        let mut input = child.stdin.take().unwrap();
        let _ = input.write_all(b"\n");
        drop(input);
        child.wait().unwrap();
        *kept.borrow_mut() = Some(stop_from_another_engine(
            engine,
            root.clone(),
            |engine| engine,
            move |engine| sessions_stop_finished_since(engine, since),
        ));
    });

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    let _ = stop_ended(&stopper);
    kill(group.get(), true);
    assert!(said.contains("cancelled its runtime update"), "{said}");
    assert_eq!(spawned.get(), 0, "no updater started");
    assert!(!running_mark(&engine).exists());
    let written = stop_entries_since(&engine, since);
    let whole: Vec<_> = written.iter().filter(|e| e.0 == "sandbox stop").collect();
    assert_eq!(whole.len(), 1, "{written:?}");
    let (_, result, message) = whole[0];
    assert_eq!(*result, AuditResult::Failed, "{message}");
    assert!(message.contains("left members running"), "{message}");
    assert!(
        message.contains("cancelled the runtime update that ran"),
        "{message}"
    );
}

/// A `sandbox stop` from another command cancels an update, then fails
/// before it ends any session: its service manager does not answer when it
/// lists the services to remove. Its `sandbox stop` entry is written all
/// the same, failed, saying the update it cancelled is not confirmed ended.
#[test]
fn a_stop_that_cancels_an_update_and_fails_early_records_a_failed_stop() {
    let (dir, mut engine, _fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let root = root_of(&dir);
    let since = last_seq(&engine);
    let stopper: StopRunning = Rc::new(RefCell::new(None));
    let kept = Rc::clone(&stopper);
    at_each_step(&mut engine, move |engine, at| {
        if at != UpdateAt::Command(0) {
            return;
        }
        let unanswered = |engine: Engine| {
            let fake = FakeServices::default();
            *fake.refuse_installed.borrow_mut() = true;
            engine.with_services(Box::new(Rc::new(fake)))
        };
        *kept.borrow_mut() = Some(stop_from_another_engine(
            engine,
            root.clone(),
            unanswered,
            |_| false,
        ));
    });

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    let stopped = stop_ended(&stopper).unwrap_err();
    assert!(said.contains("cancelled its runtime update"), "{said}");
    assert!(
        stopped.contains("the service manager did not answer"),
        "{stopped}"
    );
    let written = stop_entries_since(&engine, since);
    let whole: Vec<_> = written.iter().filter(|e| e.0 == "sandbox stop").collect();
    assert_eq!(whole.len(), 1, "{written:?}");
    let (_, result, message) = whole[0];
    assert_eq!(*result, AuditResult::Failed, "{message}");
    assert!(message.contains("not confirmed ended"), "{message}");
    assert!(
        message.contains("the service manager did not answer"),
        "{message}"
    );
}

/// A `sandbox stop` cancels an update whose step 9 then holds the lifecycle
/// turn and the state lock, and does not end there (held until the stop
/// gave up, as an update stalled writing its audit entry would be). The
/// stop's wait bounds writing its failed entry too: it fails within its
/// wait, saying that entry could not be written, rather than waiting on the
/// state lock past it; and it never writes a success.
#[test]
fn a_stop_whose_cancelled_update_holds_the_state_lock_fails_within_its_wait() {
    let (dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let root = root_of(&dir);
    let since = last_seq(&engine);
    type Stopper = (
        std::time::Instant,
        std::thread::JoinHandle<std::result::Result<(), String>>,
    );
    let stopper: Rc<RefCell<Option<Stopper>>> = Rc::new(RefCell::new(None));
    let took = Rc::new(Cell::new(None));
    let (kept, seen) = (Rc::clone(&stopper), Rc::clone(&took));
    at_each_step(&mut engine, move |engine, at| match at {
        UpdateAt::Command(0) => {
            let begun = std::time::Instant::now();
            *kept.borrow_mut() = Some((begun, stop_from_another_command(engine, root.clone())));
        }
        UpdateAt::InTurn => {
            let lock = engine.state.lock().unwrap();
            let begun = std::time::Instant::now();
            loop {
                if let Some((stopped, stop)) = kept.borrow().as_ref()
                    && stop.is_finished()
                {
                    seen.set(Some(stopped.elapsed()));
                    break;
                }
                assert!(
                    begun.elapsed() < Duration::from_secs(25),
                    "the stop waited on the state lock"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            drop(lock);
        }
        _ => {}
    });

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    let (_, stop) = stopper.borrow_mut().take().expect("a stop ran");
    let stopped = stop.join().unwrap().unwrap_err();
    let took = took
        .get()
        .expect("step 9 held the turn until the stop ended");
    assert!(
        took < crate::engine::holder::CANCEL_WAIT + Duration::from_secs(4),
        "{took:?}"
    );
    assert!(
        stopped.contains(
            "that this stop cancelled had not ended 8 seconds later, so whether it stopped could not be confirmed"
        ),
        "{stopped}"
    );
    assert!(
        stopped.contains(
            "the failed `sandbox stop` entry of the audit log could not be written either"
        ),
        "{stopped}"
    );
    assert!(said.contains("cancelled its runtime update"), "{said}");
    assert_eq!(spawned.get(), 0, "no updater started");
    assert!(fake.started.borrow().is_empty(), "nothing started again");
    let written = stop_entries_since(&engine, since);
    assert!(
        written
            .iter()
            .all(|e| e.0 != "sandbox stop" || e.1 == AuditResult::Failed),
        "{written:?}"
    );

    engine.update_at = None;
    done(engine.stop_sandbox(&alice(), &name, Confirm::Yes).unwrap());
    assert_eq!(state_of(&engine, &name), SandboxState::Stopped);
}

/// An agent's command paused the gateway while a confirmed update got
/// ready, and its resume, refused while the update held its claim, left it
/// to the update. The update then finds the sandbox changed since its plan
/// and ends before it stops anything, its updater never run: it installs
/// the paused gateway again itself, still holding its claim, so no service
/// is left down; never while it could run beside an updater.
#[test]
fn paused_runtime_services_are_back_after_an_update_ends_before_stopping_any() {
    let (_dir, mut engine, _fake, name) = running_hermes("0.23.1");
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let (_, shown) = engine.update_plan(&name).unwrap();
    let refused = Rc::new(RefCell::new(String::new()));
    let (said, down) = (Rc::clone(&refused), gateway.clone());
    at_each_step(&mut engine, move |engine, at| {
        if at != UpdateAt::Ready {
            return;
        }
        let name: SandboxName = "home".parse().unwrap();
        let gone = engine.pause_runtime(&alice(), &name, "for a test").unwrap();
        *said.borrow_mut() = engine
            .resume_runtime(&alice(), &name, gone)
            .unwrap_err()
            .to_string();
        assert!(
            !engine.installed_labels(&name).unwrap().contains(&down),
            "not installed beside the update"
        );
    });

    let update = engine
        .update_runtime_confirmed(&alice(), &name, &shown, None)
        .unwrap_err()
        .to_string();
    assert!(
        refused
            .borrow()
            .contains("not installed again, as a runtime update of sandbox home runs"),
        "{}",
        refused.borrow()
    );
    assert!(
        update.contains("changed while the update got ready"),
        "{update}"
    );
    assert_eq!(spawned.get(), 0, "no updater ran");
    let installed = engine.installed_labels(&name).unwrap();
    assert!(
        installed.contains(&gateway) && installed.contains(&proxy),
        "{installed:?}"
    );
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
    assert!(!running_mark(&engine).exists());
    let restored = engine
        .audit(None)
        .unwrap()
        .into_iter()
        .rfind(|e| e.intent.command == "services start")
        .expect("a services start entry");
    let restored = restored.finished.expect("finished").outcome;
    assert_eq!(restored.result, AuditResult::Ok, "{}", restored.message);
    assert!(
        restored.message.contains(gateway.as_str()),
        "{}",
        restored.message
    );
    // Nothing is left owed once they are back.
    assert!(!engine.layout.run_dir().join("home.update.paused").exists());
}

/// An update ends before it stops any service, and puts back what an
/// agent's command left to it. Another agent's command pauses the gateway
/// as soon as that update ended, before anything else runs: the update let
/// its claim go in the lifecycle turn it looked in, so this resume finds no
/// update, and installs the gateway itself rather than leave it to an
/// update that will never look again.
#[test]
fn a_resume_right_after_an_update_ended_early_installs_what_it_paused() {
    let (_dir, mut engine, _fake, name) = running_hermes("0.23.1");
    let gateway = engine.label(&name, Unit::Runtime(GATEWAY)).unwrap();
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let (_, shown) = engine.update_plan(&name).unwrap();
    let resumed = Rc::new(RefCell::new(None));
    let kept = Rc::clone(&resumed);
    at_each_step(&mut engine, move |engine, at| {
        let name: SandboxName = "home".parse().unwrap();
        match at {
            // The sandbox changes since the plan, so the update ends before
            // step 6; what this resume left to it, it puts back.
            UpdateAt::Ready => {
                let gone = engine.pause_runtime(&alice(), &name, "for a test").unwrap();
                let _ = engine.resume_runtime(&alice(), &name, gone).unwrap_err();
            }
            UpdateAt::Ended if kept.borrow().is_none() => {
                let gone = engine.pause_runtime(&alice(), &name, "for a test").unwrap();
                *kept.borrow_mut() = Some(
                    engine
                        .resume_runtime(&alice(), &name, gone)
                        .map_err(|e| e.to_string()),
                );
            }
            _ => {}
        }
    });

    let update = engine
        .update_runtime_confirmed(&alice(), &name, &shown, None)
        .unwrap_err()
        .to_string();
    assert!(
        update.contains("changed while the update got ready"),
        "{update}"
    );
    assert_eq!(spawned.get(), 0, "no updater ran");
    let resumed = resumed.borrow_mut().take().expect("a resume ran");
    assert_eq!(resumed, Ok(()));
    assert!(engine.installed_labels(&name).unwrap().contains(&gateway));
    assert!(!engine.layout.run_dir().join("home.update.paused").exists());
    assert!(!running_mark(&engine).exists());
}

/// An agent's command left the paused gateway to an update, then a `sandbox
/// stop` from another command cancels that update before it stops anything
/// and fails before it removes any service (its service manager does not
/// answer). The update ends before step 6, as cancelled: it leaves the
/// sandbox as that stop left it, and does not install the gateway again
/// (ADR 0074: a cancelled update leaves them to `sandbox start`).
#[test]
fn a_cancelled_update_that_ends_before_stopping_any_leaves_paused_services_down() {
    let (dir, mut engine, _fake, name) = running_hermes("0.23.1");
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let root = root_of(&dir);
    let stopper = Rc::new(RefCell::new(None));
    let kept = Rc::clone(&stopper);
    at_each_step(&mut engine, move |engine, at| {
        if at != UpdateAt::Ready {
            return;
        }
        let name: SandboxName = "home".parse().unwrap();
        let gone = engine.pause_runtime(&alice(), &name, "for a test").unwrap();
        let _ = engine.resume_runtime(&alice(), &name, gone).unwrap_err();
        let unanswered = |engine: Engine| {
            let fake = FakeServices::default();
            *fake.refuse_installed.borrow_mut() = true;
            engine.with_services(Box::new(Rc::new(fake)))
        };
        // The stop ends before the update goes on.
        let stop = stop_from_another_engine(engine, root.clone(), unanswered, |_| false);
        *kept.borrow_mut() = Some(stop.join().unwrap());
    });

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    let stopped = stopper
        .borrow_mut()
        .take()
        .expect("a stop ran")
        .unwrap_err();
    assert!(
        stopped.contains("the service manager did not answer"),
        "{stopped}"
    );
    assert!(
        said.contains("cancelled its runtime update before anything was stopped"),
        "{said}"
    );
    assert!(
        said.contains("were not installed again (a `sandbox stop` cancelled the update)"),
        "{said}"
    );
    assert_eq!(spawned.get(), 0, "no updater ran");
    let installed = engine.installed_labels(&name).unwrap();
    assert!(
        !installed.contains(&gateway) && installed.contains(&proxy),
        "{installed:?}"
    );
    assert!(!engine.layout.run_dir().join("home.update.paused").exists());
}

/// An agent's command left the paused gateway to an update, whose step 6
/// then fails before it asks any stop: the service manager does not answer
/// the listing its removal reads. The update ended before it stopped any
/// service, so it installs the gateway again itself, in that turn (ADR
/// 0074), though its own listing before step 6 did not have it.
#[test]
fn paused_runtime_services_are_back_after_step_six_fails_before_any_stop() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let manager = Rc::clone(&fake);
    at_each_step(&mut engine, move |engine, at| {
        let name: SandboxName = "home".parse().unwrap();
        match at {
            UpdateAt::Ready => {
                let gone = engine.pause_runtime(&alice(), &name, "for a test").unwrap();
                let _ = engine.resume_runtime(&alice(), &name, gone).unwrap_err();
            }
            UpdateAt::StepSix => {
                // The pause's stop is not step 6's.
                manager.stopped.borrow_mut().clear();
                *manager.refuse_installed.borrow_mut() = true;
                *manager.refuse_installed_once.borrow_mut() = true;
            }
            _ => {}
        }
    });

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    assert!(
        said.contains("its services and sessions could not be stopped")
            && said.contains("the service manager did not answer"),
        "{said}"
    );
    assert!(fake.stopped.borrow().is_empty(), "no stop was asked");
    assert_eq!(spawned.get(), 0, "no updater ran");
    let installed = engine.installed_labels(&name).unwrap();
    assert!(
        installed.contains(&gateway) && installed.contains(&proxy),
        "{installed:?}"
    );
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
    assert!(!engine.layout.run_dir().join("home.update.paused").exists());
    assert!(!running_mark(&engine).exists());
}

/// A host pause has recorded the gateway and not yet stopped it when step 6
/// of an update removes it, then fails as the proxy refuses its stop. The
/// put-back reads that record under the lock it installs under: the gateway
/// stays down and owed to the pause (ADR 0079), and `sandbox resume`
/// installs it.
#[test]
fn a_step_six_put_back_keeps_a_gateway_a_recorded_pause_holds_down() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let manager = Rc::clone(&fake);
    let (held, kept) = (gateway.to_string(), proxy.to_string());
    at_each_step(&mut engine, move |engine, at| {
        if at != UpdateAt::StepSix {
            return;
        }
        // The pause's row, as written before it stops what it records.
        let lock = engine.state.lock().unwrap();
        let row = crate::model::pause::SandboxPauseRecord {
            sandbox: "home".parse().unwrap(),
            labels: vec![held.clone()],
            kept: vec![kept.clone()],
            released: None,
            at: crate::model::now(),
            by: alice(),
        };
        engine
            .state
            .begin_pause(&lock, true, false, &alice(), row.at, &[row])
            .unwrap();
        drop(lock);
        *manager.refuse_stop.borrow_mut() = Some(kept.clone());
        *manager.refuse_stop_once.borrow_mut() = true;
    });

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    assert!(
        said.contains("its services and sessions could not be stopped"),
        "{said}"
    );
    assert_eq!(spawned.get(), 0, "no updater ran");
    assert!(
        fake.stopped.borrow().contains(&gateway),
        "step 6 removed it"
    );
    let installed = engine.installed_labels(&name).unwrap();
    assert!(
        !installed.contains(&gateway) && installed.contains(&proxy),
        "{installed:?}"
    );
    assert!(units_of(&fake, &gateway).is_empty(), "not installed again");
    let row = engine.state.sandbox_pause(&name).unwrap().unwrap();
    assert!(
        row.released.is_none() && row.labels.contains(&gateway.to_string()),
        "owed: {row:?}"
    );

    let resumed = engine
        .resume_sandboxes(&alice(), crate::engine::PauseScope::All, None)
        .unwrap();
    assert!(!resumed.any_failed(), "{resumed:?}");
    assert!(engine.installed_labels(&name).unwrap().contains(&gateway));
}

/// A `sandbox stop` cancels an update: the mark is written, then the state
/// lock it takes as a barrier cannot be taken. The stop fails saying the
/// update was asked to stop and that this is not confirmed, and writes its
/// failed `sandbox stop` entry, never leaving the cancellation unaccounted.
#[test]
fn a_stop_whose_cancellation_barrier_fails_records_a_failed_stop() {
    let (_dir, mut engine, _fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let since = last_seq(&engine);
    let stopped = Rc::new(RefCell::new(None));
    let kept = Rc::clone(&stopped);
    at_each_step(&mut engine, move |engine, at| {
        if at != UpdateAt::Command(0) {
            return;
        }
        let name: SandboxName = "home".parse().unwrap();
        crate::engine::holder::test_hooks::fail_next_cancel_barrier_with(Error::Session {
            what: "the state lock could not be taken".to_owned(),
        });
        *kept.borrow_mut() = Some(
            engine
                .stop_sandbox(&alice(), &name, Confirm::Yes)
                .map(|_| ())
                .map_err(|e| e.to_string()),
        );
    });

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    let stopped = stopped
        .borrow_mut()
        .take()
        .expect("a stop ran")
        .unwrap_err();
    assert!(
        stopped.contains("was asked to stop")
            && stopped.contains("not confirmed")
            && stopped.contains("the state lock could not be taken"),
        "{stopped}"
    );
    assert!(said.contains("cancelled its runtime update"), "{said}");
    assert_eq!(spawned.get(), 0, "no updater started");
    let written = stop_entries_since(&engine, since);
    let whole: Vec<_> = written.iter().filter(|e| e.0 == "sandbox stop").collect();
    assert_eq!(whole.len(), 1, "{written:?}");
    let (_, result, message) = whole[0];
    assert_eq!(*result, AuditResult::Failed, "{message}");
    assert!(message.contains("not confirmed ended"), "{message}");
    assert!(
        message.contains("the state lock could not be taken"),
        "{message}"
    );
}

/// A `sandbox stop` cancels an update: the mark is renamed into place, then
/// its folder's entry cannot be made durable. The updater may see the mark
/// already, so the stop does not say nothing changed: it fails saying the
/// update was asked to stop and that this is not confirmed, and writes its
/// failed `sandbox stop` entry, as when the barrier after it fails.
#[test]
fn a_stop_whose_cancellation_mark_is_not_made_durable_records_a_failed_stop() {
    let (_dir, mut engine, _fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let since = last_seq(&engine);
    let stopped = Rc::new(RefCell::new(None));
    let kept = Rc::clone(&stopped);
    at_each_step(&mut engine, move |engine, at| {
        if at != UpdateAt::Command(0) {
            return;
        }
        let name: SandboxName = "home".parse().unwrap();
        crate::engine::holder::test_hooks::fail_next_mark_sync_with(Error::Session {
            what: "the folder could not be synced".to_owned(),
        });
        *kept.borrow_mut() = Some(
            engine
                .stop_sandbox(&alice(), &name, Confirm::Yes)
                .map(|_| ())
                .map_err(|e| e.to_string()),
        );
    });

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    let stopped = stopped
        .borrow_mut()
        .take()
        .expect("a stop ran")
        .unwrap_err();
    assert!(
        stopped.contains("was asked to stop")
            && stopped.contains("not confirmed")
            && stopped.contains("the folder could not be synced")
            && !stopped.contains("nothing was changed"),
        "{stopped}"
    );
    assert!(said.contains("cancelled its runtime update"), "{said}");
    assert_eq!(spawned.get(), 0, "no updater started");
    let written = stop_entries_since(&engine, since);
    let whole: Vec<_> = written.iter().filter(|e| e.0 == "sandbox stop").collect();
    assert_eq!(whole.len(), 1, "{written:?}");
    let (_, result, message) = whole[0];
    assert_eq!(*result, AuditResult::Failed, "{message}");
    assert!(message.contains("not confirmed ended"), "{message}");
    assert!(
        message.contains("the folder could not be synced"),
        "{message}"
    );
}

/// A `sandbox stop` cancels an update, a session open then leaves members
/// running, and the stop's wait for the update to end fails. The stop fails,
/// and both what it says and its failed `sandbox stop` entry keep that
/// members survived, never saying its sessions ended.
#[test]
fn a_stop_with_survivors_whose_cancellation_is_unconfirmed_keeps_the_survivors() {
    use std::io::{BufRead, Write};
    use std::os::unix::process::CommandExt;
    let (_dir, mut engine, _fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let since = last_seq(&engine);
    let stopped = Rc::new(RefCell::new(None));
    let group = Rc::new(Cell::new(0));
    let (kept, led) = (Rc::clone(&stopped), Rc::clone(&group));
    at_each_step(&mut engine, move |engine, at| {
        if at != UpdateAt::Command(0) {
            return;
        }
        let name: SandboxName = "home".parse().unwrap();
        // A session opened after step 6, whose program leaves a process in
        // its group and exits once recorded.
        let mut child = spawn_unmarked(
            std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    "sleep 30 </dev/null >/dev/null 2>&1 & echo $!; read _",
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .process_group(0),
        )
        .unwrap();
        led.set(child.id());
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert!(line.trim().parse::<u32>().is_ok(), "{line}");
        {
            let lock = engine.state.lock().unwrap();
            stand_in_session(engine, &lock, &name, &child).unwrap();
        }
        let mut input = child.stdin.take().unwrap();
        let _ = input.write_all(b"\n");
        drop(input);
        child.wait().unwrap();
        crate::engine::holder::test_hooks::fail_next_cancel_wait_with(Error::Session {
            what: "the update could not be waited for".to_owned(),
        });
        *kept.borrow_mut() = Some(
            engine
                .stop_sandbox(&alice(), &name, Confirm::Yes)
                .map(|_| ())
                .map_err(|e| e.to_string()),
        );
    });

    let said = engine
        .update_runtime(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    kill(group.get(), true);
    let stopped = stopped
        .borrow_mut()
        .take()
        .expect("a stop ran")
        .unwrap_err();
    assert!(
        stopped.contains("left members running")
            && stopped.contains("the update could not be waited for"),
        "{stopped}"
    );
    assert!(!stopped.contains("its sessions ended"), "{stopped}");
    assert!(said.contains("cancelled its runtime update"), "{said}");
    assert_eq!(spawned.get(), 0, "no updater started");
    let written = stop_entries_since(&engine, since);
    let whole: Vec<_> = written.iter().filter(|e| e.0 == "sandbox stop").collect();
    assert_eq!(whole.len(), 1, "{written:?}");
    let (_, result, message) = whole[0];
    assert_eq!(*result, AuditResult::Failed, "{message}");
    assert!(message.contains("not confirmed ended"), "{message}");
    assert!(message.contains("left members running"), "{message}");
    assert!(!message.contains("its sessions ended"), "{message}");
}

/// The mark of an update that did not end names its updater's output in a
/// line that does not read: that is never taken for no output named. The
/// stop keeps the mark and fails saying so; with the line put right and
/// nothing holding that output, a stop clears it on Linux and keeps it
/// on macOS, where the pipe lookup is unavailable.
#[test]
fn a_stop_keeps_the_mark_while_its_updaters_output_cannot_be_read() {
    let (_dir, engine, _fake, name) = hermes_with_services();
    let running = running_mark(&engine);
    std::fs::create_dir_all(engine.layout.run_dir()).unwrap();
    for line in ["output pipe:[12x]", "output pipe:[12] since 5"] {
        std::fs::write(&running, format!("enclos runtime update\n{line}\n")).unwrap();
        let said = engine
            .stop_sandbox(&alice(), &name, Confirm::Yes)
            .unwrap_err()
            .to_string();
        assert!(
            said.contains("which pipe its updater's output is cannot be read")
                && said.contains(line),
            "{said}"
        );
        assert!(running.exists());
        let (result, message) = last_stop_entry(&engine);
        assert_eq!(result, AuditResult::Failed, "{message}");
    }

    // A pipe no process holds, since this process started.
    let (reader, writer) = std::io::pipe().unwrap();
    let pipe = rustix::fs::fstat(&reader).unwrap().st_ino;
    drop((reader, writer));
    engine.mark_update_output(&name, pipe).unwrap();
    check_stop_after_output_released(&engine, &name);
}

/// What an updater left holds its output, unseen: the look at that pipe
/// (stood in) sees no process holding it, but one of this user's that
/// cannot be read, as one that is not dumpable, which started since the
/// update did. That is not taken for "not held": the stop keeps the
/// update's mark, fails saying which process, its audit entry failed, and
/// the next update and start are refused. The look is given the pipe the
/// mark names and when the update's process started. Once nothing may
/// hold it, a stop clears the mark.
#[test]
fn a_stop_keeps_the_mark_while_an_unreadable_process_may_hold_the_output() {
    let (_dir, mut engine, _fake, name) = hermes_with_services();
    engine.mark_update_output(&name, 4321).unwrap();
    let asked = Rc::new(RefCell::new(Vec::new()));
    let unseen = Rc::new(Cell::new(true));
    let (seen, hides) = (Rc::clone(&asked), Rc::clone(&unseen));
    engine.pipe_look = Some(Box::new(move |pipe, after| {
        seen.borrow_mut().push((pipe, after));
        Ok(crate::lifecycle::proc::PipeHolders {
            seen: Default::default(),
            unseen: match hides.get() {
                true => [4242].into(),
                false => Default::default(),
            },
        })
    }));

    let said = engine
        .stop_sandbox(&alice(), &name, Confirm::Yes)
        .unwrap_err()
        .to_string();
    assert!(
        said.contains(
            "processes of this user that started since the update did cannot be looked at"
        ) && said.contains("(pid 4242)"),
        "{said}"
    );
    assert!(running_mark(&engine).exists());
    let (result, message) = last_stop_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
    refused_after_unended(&engine, &name);
    let started = crate::lifecycle::host::started_ticks().ok();
    assert_eq!(asked.borrow().first(), Some(&(4321, started)));

    unseen.set(false);
    done(engine.stop_sandbox(&alice(), &name, Confirm::Yes).unwrap());
    assert!(!running_mark(&engine).exists());
}

mod update_preview;

/// An upgrade of `state.db` under the services of an earlier enclos waits
/// for `--yes`, naming them and how to stop them; nothing is changed first.
#[test]
fn init_upgrades_under_running_services_only_when_told_to() {
    let (_dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
    engine.start_sandbox(&alice(), &name).unwrap();
    let bridge = engine.bridge_label().unwrap();
    fake.seed(bridge.as_str());
    // Nothing to upgrade: nothing to ask, whatever runs.
    done(engine.init(&alice(), Confirm::Ask).unwrap());

    crate::state::sqlite::make_at_the_schema_before(&engine.layout.state_db());
    let before = engine.state.schema().unwrap();
    let audited = engine.audit(None).unwrap().len();
    let err = engine.init(&alice(), Confirm::Ask).unwrap_err();
    assert_eq!(err.exit_code(), 3);
    let said = err.to_string();
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    assert!(
        said.contains(&format!("\n  stop {bridge} {gateway} {proxy}\n  enclos init\n  enclos sandbox start home\n  enclos app start\n")),
        "{said}"
    );
    assert_eq!(engine.state.schema().unwrap(), before);
    assert_eq!(engine.audit(None).unwrap().len(), audited);

    let Planned::DryRun(plan) = engine.init(&alice(), Confirm::DryRun).unwrap() else {
        panic!("a dry run only plans");
    };
    assert!(plan.changes[0].starts_with("upgrade state.db from schema"));
    assert!(plan.changes[1].contains(proxy.as_str()), "{plan:?}");
    assert_eq!(engine.state.schema().unwrap(), before);

    let report = done(engine.init(&alice(), Confirm::Yes).unwrap());
    assert!(report.migration.changed());
    let running = report.running.unwrap();
    assert_eq!(running.services, [bridge, gateway, proxy]);
    assert_eq!(
        running.afterwards("restart"),
        ["enclos sandbox restart home", "enclos app start"]
    );
}

#[test]
fn init_upgrades_without_asking_once_the_services_are_stopped() {
    let (_dir, engine, fake, name) = sandbox_with_services(None);
    engine.start_sandbox(&alice(), &name).unwrap();
    // As the command it gives leaves them: installed, and not running.
    let labels = engine.installed_labels(&name).unwrap();
    fake.unloaded.borrow_mut().extend(labels);
    crate::state::sqlite::make_at_the_schema_before(&engine.layout.state_db());
    let report = done(engine.init(&alice(), Confirm::Ask).unwrap());
    assert!(report.migration.changed() && report.running.is_none());

    // It cannot be told what runs: said, and asked.
    crate::state::sqlite::make_at_the_schema_before(&engine.layout.state_db());
    *fake.refuse_installed.borrow_mut() = true;
    let err = engine.init(&alice(), Confirm::Ask).unwrap_err();
    assert!(
        err.to_string().contains("cannot tell what services run"),
        "{err}"
    );
}

/// A proxy no service runs, as an open session's, counts too.
#[test]
fn init_sees_the_proxy_of_an_open_session() {
    let (_dir, engine, _, name) = sandbox_with_services(None);
    let socket = engine.layout.proxy_socket(name.as_str());
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let _proxy = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    crate::state::sqlite::make_at_the_schema_before(&engine.layout.state_db());
    let err = engine.init(&alice(), Confirm::Ask).unwrap_err();
    assert!(
        err.to_string().contains("the proxy of sandbox home"),
        "{err}"
    );
}

/// A bridge's marker held, as by a bridge that runs, whose words cannot be
/// read: whether a bridge runs is unknown, so the upgrade waits for `--yes`
/// as it does for one that says it runs.
#[test]
fn init_asks_while_a_held_bridge_marker_cannot_be_read() {
    let (_dir, engine, _, _) = sandbox_with_services(None);
    let path = engine.layout.run_dir().join("app-bridge.serving");
    std::fs::create_dir_all(engine.layout.run_dir()).unwrap();
    let said = serde_json::json!({
        "pid": 4242, "stage": "ready", "port": 7777, "transport": "tailscale",
    });
    std::fs::write(&path, said.to_string()).unwrap();
    let marker = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    marker.try_lock().unwrap();
    crate::state::sqlite::make_at_the_schema_before(&engine.layout.state_db());
    let before = engine.state.schema().unwrap();
    let audited = engine.audit(None).unwrap().len();

    // What it says can be read: named, and asked.
    let err = engine.init(&alice(), Confirm::Ask).unwrap_err();
    assert_eq!(err.exit_code(), 3);
    assert!(
        err.to_string()
            .contains("a bridge of this install runs already, process 4242"),
        "{err}"
    );

    // Emptied, then not JSON, while still held: unknown, and asked.
    for words in [&b""[..], b"{\"pid\": 42"] {
        marker.set_len(0).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&marker, words, 0).unwrap();
        let err = engine.init(&alice(), Confirm::Ask).unwrap_err();
        assert_eq!(err.exit_code(), 3, "{err}");
        assert!(
            err.to_string()
                .contains("perhaps a bridge: enclos cannot tell whether one runs"),
            "{err}"
        );
        assert_eq!(engine.state.schema().unwrap(), before);
        assert_eq!(engine.audit(None).unwrap().len(), audited);
    }

    // Let go, as when its bridge ended: nothing runs, nothing to ask.
    drop(marker);
    let report = done(engine.init(&alice(), Confirm::Ask).unwrap());
    assert!(report.migration.changed() && report.running.is_none());
}

/// A proxy whose service starts just after `init` found it stopped: it is
/// looked at again under the state lock, before the upgrade, and asked for.
/// Only that gap is closed: one that starts after the second look is not
/// seen (the service manager is not part of the state lock).
#[test]
fn init_asks_for_a_proxy_that_starts_just_after_it_was_found_stopped() {
    let (_dir, engine, fake, name) = sandbox_with_services(None);
    engine.start_sandbox(&alice(), &name).unwrap();
    let proxy = engine.label(&name, Unit::Proxy).unwrap();
    let labels = engine.installed_labels(&name).unwrap();
    crate::state::sqlite::make_at_the_schema_before(&engine.layout.state_db());
    let before = engine.state.schema().unwrap();
    let audited = engine.audit(None).unwrap().len();

    // Running already, at the first look: named, and asked.
    fake.unloaded
        .borrow_mut()
        .extend(labels.iter().filter(|l| **l != proxy).cloned());
    let err = engine.init(&alice(), Confirm::Ask).unwrap_err();
    assert_eq!(err.exit_code(), 3);
    assert!(err.to_string().contains(proxy.as_str()), "{err}");
    assert_eq!(engine.state.schema().unwrap(), before);

    // Stopped at the first look, and started as soon as it was looked at.
    fake.unloaded.borrow_mut().push(proxy.clone());
    let units = Rc::downgrade(&fake);
    let looked = Rc::new(RefCell::new(0));
    let seen = Rc::clone(&looked);
    let started = proxy.clone();
    *fake.on_run_state.borrow_mut() = Some(Box::new(move |label| {
        if *label == started {
            *seen.borrow_mut() += 1;
            let units = units.upgrade().unwrap();
            units.unloaded.borrow_mut().retain(|l| l != label);
        }
    }));
    let err = engine.init(&alice(), Confirm::Ask).unwrap_err();
    assert_eq!(err.exit_code(), 3);
    assert!(err.to_string().contains(proxy.as_str()), "{err}");
    assert_eq!(*looked.borrow(), 2, "looked at before and under the lock");
    assert_eq!(engine.state.schema().unwrap(), before);
    assert_eq!(engine.audit(None).unwrap().len(), audited);
}
