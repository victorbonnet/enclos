//! A runtime in a sandbox: its install, agents, settings, channels and
//! secrets, and its service's launch and stop (design §8, §9).

mod cgroups;

use super::policy::with_sandbox_on;
use super::*;
use crate::lifecycle::marker::spawn_unmarked;
use crate::model::agent::{AgentName, AgentRecord};
use crate::model::runtime::RuntimeKind;
use crate::runtime::RuntimeAgentName;
use crate::runtime::{
    AgentDeleteMode, HomeFile, Installer, RuntimeAdapter, SandboxCommand, Unreadable,
    hermes::Hermes,
};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[test]
fn an_installed_runtime_adds_its_endpoints_as_a_new_policy_version() {
    let (_dir, engine, name) = with_sandbox_on(FakeBackend::available(BackendKind::Seatbelt));
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let mut record = engine.state.get(&name)?.unwrap();
                record.runtime = Some(RuntimeKind::Hermes);
                engine.state.put(lock, &record)?;
                let overrides = engine.layout.read_policy("home")?;
                engine
                    .checked_policy(&name, &overrides)
                    .and_then(|s| engine.store_policy(lock, &alice(), &name, &overrides, &s, None))
            },
        )
        .unwrap();
    let view = engine.policy(&name).unwrap();
    assert_eq!(view.version.version, 2);
    assert!(
        view.snapshot
            .policy
            .net
            .allow
            .contains(&"chatgpt.com".to_owned())
    );
    assert_eq!(
        view.snapshot.inputs.adapter.as_ref().unwrap().runtime,
        "hermes"
    );
    // The adapter adds destinations and nothing else.
    let first = engine.state.policy_history(&name).unwrap()[0].clone();
    assert_eq!(first.version, 1);
    assert_eq!(view.snapshot.policy.fs.write, ["{home}"]);
    assert!(
        view.snapshot
            .policy
            .fs
            .read_deny
            .iter()
            .any(|p| p == "~/.ssh")
    );
}

#[test]
fn saving_the_active_policy_again_adds_no_version() {
    let (_dir, engine, name) = with_sandbox_on(FakeBackend::available(BackendKind::Seatbelt));
    for _ in 0..2 {
        engine
            .write(
                &alice(),
                "test",
                None,
                |_| String::new(),
                |lock| {
                    let overrides = engine.layout.read_policy("home")?;
                    engine.checked_policy(&name, &overrides).and_then(|s| {
                        engine.store_policy(lock, &alice(), &name, &overrides, &s, None)
                    })
                },
            )
            .unwrap();
    }
    assert_eq!(engine.policy(&name).unwrap().version.version, 1);
    assert_eq!(engine.state.policy_history(&name).unwrap().len(), 1);
}

#[test]
fn agents_need_a_runtime_first() {
    let (_dir, engine, name) = with_sandbox_on(FakeBackend::available(BackendKind::Seatbelt));
    let err = engine.agents(&name).unwrap_err();
    assert!(err.to_string().contains("no runtime yet"), "{err}");
    assert!(
        err.to_string()
            .contains("enclos runtime install hermes --sandbox home"),
        "{err}"
    );
}

/// Hermes's adapter with an installer of the test's own: `url` is a
/// `file://` URL to it and `sha256` its hash, which the audit entry should
/// name.
pub(super) struct TestRuntime {
    url: String,
    pub(super) sha256: String,
    delete_mode: AgentDeleteMode,
    configure_pauses: bool,
}

impl TestRuntime {
    pub(super) fn new(dir: &Path, script: &str) -> TestRuntime {
        let installer = dir.join("install.sh");
        std::fs::write(&installer, script).unwrap();
        let digest = <sha2::Sha256 as sha2::Digest>::digest(script.as_bytes());
        let sha256 = digest.iter().map(|b| format!("{b:02x}")).collect();
        TestRuntime {
            url: format!("file://{}", installer.display()),
            sha256,
            delete_mode: AgentDeleteMode::PauseRuntime,
            configure_pauses: false,
        }
    }
}

impl RuntimeAdapter for TestRuntime {
    fn kind(&self) -> RuntimeKind {
        RuntimeKind::Hermes
    }
    fn version(&self) -> &'static str {
        Hermes.version()
    }
    fn endpoints(&self) -> &'static str {
        Hermes.endpoints()
    }
    fn installer(&self) -> Installer {
        Installer {
            url: self.url.clone(),
            args: vec!["--non-interactive".into()],
        }
    }
    fn home_files(&self, backend: BackendKind) -> Vec<HomeFile> {
        Hermes.home_files(backend)
    }
    fn login(&self) -> String {
        Hermes.login()
    }
    fn create_agent(&self, name: &AgentName) -> SandboxCommand {
        Hermes.create_agent(name)
    }
    fn delete_agent(&self, name: &AgentName) -> Option<SandboxCommand> {
        Hermes.delete_agent(name)
    }
    fn agent_delete_mode(&self) -> AgentDeleteMode {
        self.delete_mode
    }
    fn configure_pauses(&self, _backend: BackendKind) -> bool {
        self.configure_pauses
    }
    fn agent_secrets_source(
        &self,
        agent: &RuntimeAgentName,
        file: &Path,
    ) -> Option<Vec<SandboxCommand>> {
        Hermes.agent_secrets_source(agent, file)
    }
    fn reads_agent_secrets(&self, text: &str, file: &Path) -> bool {
        Hermes.reads_agent_secrets(text, file)
    }
    fn set_setting(
        &self,
        agent: &RuntimeAgentName,
        key: &str,
        value: &str,
    ) -> Option<SandboxCommand> {
        Hermes.set_setting(agent, key, value)
    }
    fn agent_facts(&self, agent: &RuntimeAgentName) -> crate::runtime::AgentFacts {
        Hermes.agent_facts(agent)
    }
    fn agent_files(&self, name: &AgentName) -> String {
        Hermes.agent_files(name)
    }
    fn talk(&self, agent: &AgentName) -> String {
        Hermes.talk(agent)
    }
    fn services(&self) -> Vec<crate::runtime::RuntimeService> {
        Hermes.services()
    }
    fn agents_in(&self, home: &Path) -> std::result::Result<Vec<RuntimeAgentName>, Unreadable> {
        Hermes.agents_in(home)
    }
}

/// An installer that puts a `hermes` stub on the sandbox's PATH, which
/// records its calls in the home and fails while `hermes-fails` exists.
/// While `identity-pending` exists, its delete answers as Hermes 0.23.0's
/// does when the profile's session and routing records are not purged:
/// the folder removed, exit 1, naming `purge-identity`, which then succeeds
/// unless `purge-fails` exists. While `gateway-runs` exists, as a running
/// gateway owns every profile, its delete stops halfway, as Hermes
/// 0.23.0's does: the profile marked deleted, its folder kept, exit 1.
/// Its create copies `default`'s `config.yaml`, when there is one, as
/// `--clone-from` does.
pub(super) const INSTALLS: &str = "#!/bin/sh
mkdir -p \"$HOME/.local/bin\"
cat > \"$HOME/.local/bin/hermes\" <<'STUB'
#!/bin/sh
printf '%s\\n' \"$*\" >> \"$HOME/hermes-calls\"
[ -f \"$HOME/hermes-fails\" ] && exit 3
[ -f \"$HOME/hermes-token-fails\" ] && [ \"$5\" = platforms.telegram.token ] && exit 3
[ -f \"$HOME/hermes-after-fails\" ] && [ \"$5\" = secrets.command.enabled ] && exit 3
if [ \"$1 $2 $4 $5\" = \"profile create --clone-from default\" ] && [ -f \"$HOME/.hermes/config.yaml\" ]; then
  mkdir -p \"$HOME/.hermes/profiles/$3\"
  cp \"$HOME/.hermes/config.yaml\" \"$HOME/.hermes/profiles/$3/config.yaml\"
fi
if [ \"$1 $2\" = \"profile delete\" ] && [ -f \"$HOME/gateway-runs\" ]; then
  mkdir -p \"$HOME/.hermes/profiles/.deleted\"
  echo deleted > \"$HOME/.hermes/profiles/.deleted/$3\"
  echo \"Error: Could not remove profile directory $HOME/.hermes/profiles/$3: a running gateway still owns this profile; retry the delete once it settles\" >&2
  exit 1
fi
if [ \"$1 $2\" = \"profile delete\" ] && [ -f \"$HOME/identity-pending\" ]; then
  rm -rf \"$HOME/.hermes/profiles/$3\"
  echo \"Error: Profile '$3' was deleted, but its session/routing identity settlement is still pending — run: hermes profile purge-identity $3\" >&2
  exit 1
fi
[ \"$1 $2\" = \"profile purge-identity\" ] && [ -f \"$HOME/purge-fails\" ] && exit 1
if [ \"$1 $2\" = \"profile delete\" ] && [ ! -f \"$HOME/hermes-keeps\" ]; then
  rm -rf \"$HOME/.hermes/profiles/$3\"
fi
[ \"$2\" = import ] && cat \"$3\" > \"$HOME/imported-$5\"
exit 0
STUB
chmod 700 \"$HOME/.local/bin/hermes\"
echo \"installed $*\" > \"$HOME/installed\"
";

/// The number of `SIGUSR1`, which differs between the two systems.
const USR1: i32 = if cfg!(target_os = "macos") { 30 } else { 10 };

/// Engine tests start real proxies on this host's ports: one at a time,
/// with every other test run of this user too.
static HOST_PORTS: crate::host_ports::HostPorts = crate::host_ports::HostPorts;

/// `ask` again while it is `None`, the lock busy, as a service's wait
/// loop asks again: another test's child, forked while this test held
/// the state lock, holds a copy of its descriptor until it execs, and so
/// the lock, a moment after this test dropped it.
fn answered<T>(mut ask: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let asked = ask();
        if asked.is_some() || std::time::Instant::now() > deadline {
            return asked;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The proxy a [`Lab`] runs: it listens on the port it is given and closes
/// every connection, until its parent, the test process, is gone. A test
/// stopped from outside never drops its lab, and a proxy left listening in
/// the proxy range would take the port of the next sandbox of every later
/// run. Unlike `nc -lk`, it holds its port without a gap, where the
/// engine's check for a free port would take the port for free.
const FAKE_PROXY: &str = "use Socket; my $parent = getppid(); \
    socket(my $s, PF_INET, SOCK_STREAM, 0) or die \"socket: $!\\n\"; \
    setsockopt($s, SOL_SOCKET, SO_REUSEADDR, 1) or die \"setsockopt: $!\\n\"; \
    bind($s, sockaddr_in($ARGV[0], INADDR_LOOPBACK)) or die \"bind: $!\\n\"; \
    listen($s, 16) or die \"listen: $!\\n\"; \
    my $wait = \"\"; vec($wait, fileno($s), 1) = 1; \
    while (getppid() == $parent) { \
    if (select(my $ready = $wait, undef, undef, 1) > 0) { accept(my $c, $s) and close $c; } }";

/// A sandbox whose proxy is a listener this test stands in ([`FAKE_PROXY`]),
/// so that sessions can run through the fake backend; stopped when dropped,
/// so the listener never outlives the test.
struct Lab {
    _dir: TempDir,
    engine: Engine,
    name: SandboxName,
    home: PathBuf,
}

impl Lab {
    fn new() -> Lab {
        Lab::with_services(None)
    }

    /// A lab whose engine installs services through `services`.
    fn with_services(services: Option<Box<dyn crate::service::ServiceManager>>) -> Lab {
        Lab::build(services, None, None, &super::Root::usual())
    }

    /// A lab whose `launch` stops a session's members with `stop` once
    /// told to end.
    fn stopping_with(stop: crate::engine::StopMembers) -> Lab {
        Lab::build(None, Some(stop), None, &super::Root::usual())
    }

    /// A lab whose engine keeps secrets in `secrets`.
    fn with_secrets(secrets: Box<dyn crate::secrets::Stores>) -> Lab {
        Lab::build(None, None, Some(secrets), &super::Root::usual())
    }

    /// [`Lab::with_secrets`], enclos's folder at `root`.
    fn with_secrets_under(secrets: Box<dyn crate::secrets::Stores>, root: &super::Root) -> Lab {
        Lab::build(None, None, Some(secrets), root)
    }

    fn build(
        services: Option<Box<dyn crate::service::ServiceManager>>,
        stop: Option<crate::engine::StopMembers>,
        secrets: Option<Box<dyn crate::secrets::Stores>>,
        root: &super::Root,
    ) -> Lab {
        Lab::build_on(BackendKind::Seatbelt, services, stop, secrets, root)
    }

    fn on_backend(
        backend: BackendKind,
        services: Option<Box<dyn crate::service::ServiceManager>>,
    ) -> Lab {
        let root = if backend == BackendKind::Bubblewrap {
            super::Root {
                parent: std::env::temp_dir(),
                leaf: "e".to_owned(),
            }
        } else {
            super::Root::usual()
        };
        Lab::build_on(backend, services, None, None, &root)
    }

    fn build_on(
        backend: BackendKind,
        services: Option<Box<dyn crate::service::ServiceManager>>,
        stop: Option<crate::engine::StopMembers>,
        secrets: Option<Box<dyn crate::secrets::Stores>>,
        root: &super::Root,
    ) -> Lab {
        let (dir, engine) =
            super::engine_under(vec![Box::new(FakeBackend::available(backend))], root);
        done(engine.init(&alice(), Confirm::Yes).unwrap());
        let name: SandboxName = "home".parse().unwrap();
        let spec = crate::engine::SandboxSpec {
            name: name.clone(),
            backend,
            template: "assistant".parse().unwrap(),
        };
        done(engine.create_sandbox(&alice(), spec, Confirm::Yes).unwrap());
        let engine = match services {
            Some(services) => engine.with_services(services),
            None => engine,
        };
        let engine = match secrets {
            Some(secrets) => engine.with_secrets(secrets),
            None => engine,
        };
        let engine = match stop {
            Some(stop) => engine.with_stop_members(stop),
            None => engine,
        };
        let proxy = dir.path().join("proxy.sh");
        if backend == BackendKind::Bubblewrap {
            let socket = engine.layout.proxy_socket("home");
            let sock_dir = socket.parent().unwrap();
            let sock_name = socket.file_name().unwrap().to_string_lossy();
            let unix_proxy = "use IO::Socket::UNIX; my $p = getppid(); my $path = $ARGV[0]; \
                 unlink $path; \
                 my $s = IO::Socket::UNIX->new(Local => $path, Type => SOCK_STREAM, Listen => 16) or die \"unix: $!\\n\"; \
                 my $w = \"\"; vec($w, fileno($s), 1) = 1; \
                 while (getppid() == $p) { if (select(my $r = $w, undef, undef, 1) > 0) { my $c = $s->accept(); close $c if $c; } }";
            crate::test_scripts::write_script(
                &proxy,
                &format!(
                    "mkdir -p '{}'\ncd '{}'\nexec /usr/bin/perl -e '{unix_proxy}' '{sock_name}'",
                    sock_dir.display(),
                    sock_dir.display()
                ),
            );
        } else {
            crate::test_scripts::write_script(
                &proxy,
                &format!(
                    "echo \"fake proxy on port $5\" >&2\nexec /usr/bin/perl -e '{FAKE_PROXY}' \"$5\""
                ),
            );
        }
        let home = engine.layout.sandbox_home("home");
        Lab {
            _dir: dir,
            engine: engine.with_exe(proxy),
            name,
            home,
        }
    }

    fn install(&self, script: &str, confirm: Confirm) -> Result<Planned<InstallEnd>> {
        let runtime = TestRuntime::new(self._dir.path(), script);
        self.engine
            .install_runtime_with(&alice(), &self.name, &runtime, confirm)
    }

    fn runtime(&self) -> Option<RuntimeKind> {
        self.engine.state.get(&self.name).unwrap().unwrap().runtime
    }

    fn allows(&self, host: &str) -> bool {
        self.engine
            .policy(&self.name)
            .unwrap()
            .snapshot
            .policy
            .net
            .allow
            .contains(&host.to_owned())
    }

    fn audit(&self) -> String {
        self.engine
            .audit(None)
            .unwrap()
            .iter()
            .map(|e| format!("{} {:?}", e.intent.command, e.finished))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The summary of the last finished audit entry for `command`.
    fn summary(&self, command: &str) -> String {
        self.engine
            .audit(None)
            .unwrap()
            .into_iter()
            .rfind(|e| e.intent.command == command)
            .and_then(|e| e.finished)
            .map(|f| f.outcome.message)
            .unwrap_or_else(|| panic!("no finished {command} entry"))
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.engine.stop_sandbox(&alice(), &self.name, Confirm::Yes);
    }
}

#[test]
fn a_dry_run_of_an_install_says_what_it_would_change_and_changes_nothing() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let entries = lab.engine.audit(None).unwrap().len();
    let Planned::DryRun(plan) = lab.install(INSTALLS, Confirm::DryRun).unwrap() else {
        panic!("a dry run installed");
    };
    let plan = plan.changes.join("\n");
    assert!(
        plan.contains("allow the 14 destinations hermes needs"),
        "{plan}"
    );
    // Listening is what the adapter brings, like its destinations: named,
    // and not an "also" change that would ask first (ADR 0028).
    assert!(
        plan.contains("let sandbox home listen for hermes (ADR 0028), on TCP, any port but enclos's proxy ports, on every address: what listens in this sandbox can serve the network"),
        "{plan}"
    );
    assert!(!plan.contains("also "), "{plan}");
    assert!(
        plan.contains("download the hermes installer from file://"),
        "{plan}"
    );
    // A Seatbelt sandbox's host: the line a Mac has always shown.
    assert!(
        plan.contains(" on this Mac, as it is served now (ADR 0029)"),
        "{plan}"
    );
    assert!(plan.contains("start the proxy"), "{plan}");
    assert_eq!(lab.engine.audit(None).unwrap().len(), entries);
    assert_eq!(lab.runtime(), None);
    assert_eq!(lab.engine.policy(&lab.name).unwrap().version.version, 1);
    assert!(!lab.home.join("bin/mktemp").exists());
}

/// `policy.toml` keeping listening off wins over the adapter, and the
/// plan says Hermes's gateway then cannot start (ADR 0028).
#[test]
fn an_install_says_when_policy_toml_keeps_listening_off() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let toml = lab.engine.layout.read_policy("home").unwrap();
    let off = toml.replace("[network]", "[network]\nlisten = false");
    lab.engine.layout.write_policy("home", &off).unwrap();
    let Planned::DryRun(plan) = lab.install(INSTALLS, Confirm::DryRun).unwrap() else {
        panic!("a dry run installed");
    };
    let plan = plan.changes.join("\n");
    assert!(
        plan.contains("keep sandbox home from listening, as its policy.toml sets `listen = false`: hermes's service cannot start"),
        "{plan}"
    );
    assert!(!plan.contains("listen for hermes"), "{plan}");
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    assert!(
        !lab.engine
            .policy(&lab.name)
            .unwrap()
            .snapshot
            .policy
            .net
            .listen
    );
}

#[test]
fn an_installer_not_served_over_https_is_not_downloaded() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let mut runtime = TestRuntime::new(lab._dir.path(), INSTALLS);
    // Nothing listens here, so a curl that tried would exit 7 (could
    // not connect); it exits 1, unsupported protocol, before trying.
    runtime.url = "http://127.0.0.1:9/install.sh".into();
    let err = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
        .unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains(
            "could not download http://127.0.0.1:9/install.sh: it is not served over HTTPS"
        ) && text.contains("Update enclos"),
        "{text}"
    );
    assert_eq!(lab.runtime(), None);
    assert!(!lab.allows("chatgpt.com"));
    assert_eq!(lab.engine.policy(&lab.name).unwrap().version.version, 1);
    let installers = lab.engine.layout.sandbox_dir("home").join("installers");
    assert!(std::fs::read_dir(&installers).unwrap().all(|e| {
        !e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("hermes-install")
    }));
    assert!(
        std::fs::read_dir(&installers)
            .unwrap()
            .all(|e| { !e.unwrap().file_name().to_string_lossy().ends_with(".part") })
    );
    assert!(!lab.audit().contains("runtime install"), "{}", lab.audit());
}

#[test]
fn any_installer_runs_and_the_audit_names_its_hash() {
    // Whatever version the runtime serves (ADR 0029): the entry names
    // what ran.
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestRuntime::new(lab._dir.path(), INSTALLS);
    let Planned::Done(end) = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
        .unwrap()
    else {
        panic!("a dry run");
    };
    assert!(end.installed, "{end:?}");
    let audit = lab.audit();
    assert!(
        audit.contains(&format!("installer sha256 {}", runtime.sha256)),
        "{audit}"
    );
    // At a path of its own hash, so an install running at the same time
    // with another version cannot replace what this one runs.
    let installers = lab.engine.layout.sandbox_dir("home").join("installers");
    let named = format!("hermes-install-{}.sh", runtime.sha256);
    assert_eq!(
        std::fs::read(installers.join(&named)).unwrap(),
        INSTALLS.as_bytes()
    );
    assert!(
        std::fs::read_dir(&installers)
            .unwrap()
            .all(|e| { !e.unwrap().file_name().to_string_lossy().ends_with(".part") })
    );
}

#[test]
fn an_installer_that_fails_leaves_the_sandbox_as_before() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let end = done(lab.install("#!/bin/sh\nexit 3\n", Confirm::Yes).unwrap());
    assert!(!end.installed);
    assert_eq!(end.recorded, None);
    assert_eq!(end.end.exit, 3);
    assert_eq!(lab.runtime(), None);
    assert!(!lab.allows("chatgpt.com"));
    // The destinations came and went: two versions, back to the first's content.
    let history = lab.engine.state.policy_history(&lab.name).unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(end.policy, 3);
    let audit = lab.audit();
    assert!(audit.contains("runtime install failed"), "{audit}");
    assert!(!audit.contains("runtime installed"), "{audit}");
    assert_eq!(
        lab.summary("runtime install failed"),
        "the installer exited with 3; policy v3 without hermes's destinations"
    );
    // The home file was put in place from inside the sandbox before.
    assert!(lab.home.join("bin/mktemp").is_file());
}

/// An installer that ignores TERM and starts a process in a process group
/// of its own, which ignores TERM too, as a stuck `curl | bash` child can:
/// both pids go to `installer-pids` in the home.
const HANGS: &str = "#!/bin/sh
trap '' TERM
/usr/bin/perl -e 'setpgrp(0, 0); exec \"/bin/sleep\", \"600\"' &
printf '%s\\n%s\\n' $! $$ > \"$HOME/installer-pids.part\"
mv \"$HOME/installer-pids.part\" \"$HOME/installer-pids\"
exec /bin/sleep 600
";

/// The mobile app's bridge asks for an install nobody watches: past its
/// limit, every process of the installer is stopped, whatever its process
/// group, its session's end is recorded, and the install is undone.
#[test]
fn an_installer_past_its_time_limit_is_stopped_with_all_it_started_and_undone() {
    use crate::model::session::SessionKind;
    use std::time::{Duration, Instant};

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    // KILL half a second after TERM, rather than `STOP_GRACE`.
    let lab = Lab::stopping_with(|cgroups, session, _| {
        crate::lifecycle::stop::stop(cgroups, session, Duration::from_millis(500))
    });
    let runtime = TestRuntime::new(lab._dir.path(), HANGS);
    let started = Instant::now();
    let limit = Duration::from_secs(3);
    let end = done(
        lab.engine
            .install_runtime_limited(&alice(), &lab.name, &runtime, Confirm::Yes, Some(limit))
            .unwrap(),
    );
    assert!(started.elapsed() >= limit, "{:?}", started.elapsed());
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    assert!(!end.installed, "{end:?}");
    assert_eq!(end.stopped_after, Some(limit));
    assert_eq!(
        end.ended(),
        "did not finish within 3 seconds and was stopped"
    );
    // It ignored TERM, so KILL ended it.
    assert_eq!(end.end.signal, Some(9), "{end:?}");
    assert_eq!(end.end.left, Left::Nothing, "{end:?}");
    // The process in a group of its own is gone too.
    assert_gone(&pids_in(&lab.home.join("installer-pids")));
    let open: Vec<_> = lab
        .engine
        .state
        .sessions(&lab.name, true)
        .unwrap()
        .into_iter()
        .filter(|s| s.kind != SessionKind::Proxy)
        .collect();
    assert!(open.is_empty(), "{open:?}");
    // Undone, as after an installer that fails.
    assert_eq!(end.recorded, None);
    assert_eq!(lab.runtime(), None);
    assert!(!lab.allows("chatgpt.com"));
    assert_eq!(
        lab.summary("runtime install failed"),
        format!(
            "the installer did not finish within 3 seconds and was stopped; policy v{} without hermes's destinations",
            end.policy
        )
    );
    assert!(
        lab.summary("session end")
            .contains("stopped at its time limit"),
        "{}",
        lab.audit()
    );
    assert!(lab.engine.verify_audit().unwrap().intact());
}

#[test]
fn a_reinstall_that_fails_keeps_the_runtime_and_its_destinations() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    let before = lab.engine.policy(&lab.name).unwrap();
    assert_eq!(before.version.version, 2);

    let end = done(lab.install("#!/bin/sh\nexit 3\n", Confirm::Yes).unwrap());
    assert!(!end.installed);
    assert_eq!(end.recorded, Some(RuntimeKind::Hermes));
    assert_eq!(end.end.exit, 3);
    // The sandbox is as before the reinstall: the runtime still
    // recorded, and the same active policy, which allows its endpoints.
    assert_eq!(lab.runtime(), Some(RuntimeKind::Hermes));
    assert!(lab.allows("chatgpt.com"));
    assert!(lab.allows("github.com"));
    let after = lab.engine.policy(&lab.name).unwrap();
    assert_eq!(end.policy, 2);
    assert_eq!(after.version.version, 2);
    assert_eq!(after.snapshot.id, before.snapshot.id);
    assert_eq!(lab.engine.state.policy_history(&lab.name).unwrap().len(), 2);
    assert_eq!(
        lab.summary("runtime install failed"),
        "the installer exited with 3; hermes still recorded as installed, under policy v2"
    );
}

#[test]
fn a_proxy_a_session_started_writes_where_enclos_logs_reads() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    done(lab.install("#!/bin/sh\nexit 3\n", Confirm::Yes).unwrap());
    let files = lab.engine.log_files(&lab.name).unwrap();
    assert_eq!(files.len(), 1, "{files:?}");
    let text = std::fs::read_to_string(&files[0]).unwrap();
    assert!(text.contains("fake proxy on port "), "{text}");
}

#[test]
fn an_install_records_the_runtime_once_its_installer_exits_0_and_agents_follow() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let end = done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    assert!(end.installed);
    assert_eq!(end.policy, 2);
    assert_eq!(lab.runtime(), Some(RuntimeKind::Hermes));
    assert!(lab.allows("chatgpt.com") && lab.allows("github.com"));
    let installed = lab.engine.policy(&lab.name).unwrap().snapshot.policy;
    assert!(installed.net.listen, "the gateway may listen (ADR 0028)");
    assert_eq!(
        std::fs::read_to_string(lab.home.join("installed")).unwrap(),
        "installed --non-interactive\n"
    );
    let mode = std::fs::metadata(lab.home.join("bin/mktemp"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
    assert!(lab.audit().contains("runtime installed"), "{}", lab.audit());

    // A second install of the same runtime is allowed, another refused.
    let main: AgentName = "main".parse().unwrap();
    let Planned::DryRun(plan) = lab
        .engine
        .add_agent(&alice(), &lab.name, main.clone(), Confirm::DryRun)
        .unwrap()
    else {
        panic!("a dry run added");
    };
    assert_eq!(
        plan.changes,
        [
            "run `hermes profile create main --clone-from default` in sandbox home under policy v2",
            "run `hermes -p main config set secrets.command.enabled false` in sandbox home under policy v2",
            "record agent home/main"
        ]
    );
    assert!(!lab.home.join("hermes-calls").exists());

    let added = done(
        lab.engine
            .add_agent(&alice(), &lab.name, main.clone(), Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(added.agent.name, main);
    let Added::Created(end) = &added.how else {
        panic!("adopted: {added:?}");
    };
    assert_eq!(end.exit, 0);
    assert_eq!(
        std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap(),
        "profile create main --clone-from default\n-p main config set secrets.command.enabled false\n"
    );
    assert_eq!(lab.engine.agents(&lab.name).unwrap().len(), 1);
    // Twice is refused before the runtime runs again.
    let err = lab
        .engine
        .add_agent(&alice(), &lab.name, main.clone(), Confirm::Yes)
        .unwrap_err();
    assert!(err.to_string().contains("already has agent main"), "{err}");
    assert_eq!(
        std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap(),
        "profile create main --clone-from default\n-p main config set secrets.command.enabled false\n"
    );
    // A clone whose copied `secrets.command` cannot be turned off would
    // read the built-in agent's secrets: not recorded, and said how to
    // finish by hand (ADR 0036).
    std::fs::write(lab.home.join("hermes-after-fails"), "").unwrap();
    let err = lab
        .engine
        .add_agent(&alice(), &lab.name, "other".parse().unwrap(), Confirm::Yes)
        .unwrap_err();
    assert!(matches!(err, Error::FailedAfter { .. }), "{err}");
    assert!(
        err.to_string().contains(
            "enclos connect home -- hermes -p other config set secrets.command.enabled false"
        ),
        "{err}"
    );
    assert_eq!(lab.engine.agents(&lab.name).unwrap().len(), 1);
    std::fs::remove_file(lab.home.join("hermes-after-fails")).unwrap();
    std::fs::write(
        lab.home.join("hermes-calls"),
        "profile create main --clone-from default\n-p main config set secrets.command.enabled false\n",
    )
    .unwrap();
    // A name that is a command on the sandbox's PATH is refused.
    let err = lab
        .engine
        .add_agent(&alice(), &lab.name, "curl".parse().unwrap(), Confirm::Yes)
        .unwrap_err();
    assert!(
        err.to_string().contains("command on the sandbox's PATH"),
        "{err}"
    );
    let err = lab
        .engine
        .add_agent(&alice(), &lab.name, "hermes".parse().unwrap(), Confirm::Yes)
        .unwrap_err();
    assert!(err.to_string().contains(".local/bin/hermes"), "{err}");

    // The runtime failing leaves no record, and says how to recover.
    std::fs::write(lab.home.join("hermes-fails"), "").unwrap();
    let err = lab
        .engine
        .add_agent(&alice(), &lab.name, "other".parse().unwrap(), Confirm::Yes)
        .unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("exit 3") && text.contains("~/.hermes/profiles/other"),
        "{text}"
    );
    assert_eq!(lab.engine.agents(&lab.name).unwrap().len(), 1);

    // The stub made no profile folder: nothing for Hermes to delete.
    let Planned::DryRun(plan) = lab
        .engine
        .remove_agent(&alice(), &lab.name, &main, false, Confirm::DryRun)
        .unwrap()
    else {
        panic!("a dry run removed");
    };
    assert_eq!(
        plan.changes,
        ["remove the record of agent home/main, which Hermes no longer has"]
    );
    assert_eq!(lab.engine.agents(&lab.name).unwrap().len(), 1);
    let removed = done(
        lab.engine
            .remove_agent(&alice(), &lab.name, &main, false, Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(
        removed,
        AgentRemoved::RecordOnly {
            kind: RuntimeKind::Hermes,
            files: "~/.hermes/profiles/main".into(),
            why: FilesKept::RuntimeLacksIt,
        }
    );
    assert!(lab.engine.agents(&lab.name).unwrap().is_empty());
    let err = lab
        .engine
        .remove_agent(&alice(), &lab.name, &main, false, Confirm::Yes)
        .unwrap_err();
    assert!(err.to_string().contains("has no agent `main`"), "{err}");
}

#[test]
fn removing_an_agent_runs_the_runtimes_delete_then_removes_the_record() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    let profile = |a: &str| {
        let dir = lab.home.join(".hermes/profiles").join(a);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.yaml"), "").unwrap();
        dir
    };
    let calls = || std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap();
    for a in ["main", "kept", "broken"] {
        profile(a);
        done(
            lab.engine
                .add_agent(&alice(), &lab.name, a.parse().unwrap(), Confirm::Yes)
                .unwrap(),
        );
    }
    let main: AgentName = "main".parse().unwrap();

    // It asks first, and the dry run says what would go.
    let err = lab
        .engine
        .remove_agent(&alice(), &lab.name, &main, false, Confirm::Ask)
        .unwrap_err();
    assert!(matches!(err, Error::NeedsConfirmation { .. }), "{err}");
    let Planned::DryRun(plan) = lab
        .engine
        .remove_agent(&alice(), &lab.name, &main, false, Confirm::DryRun)
        .unwrap()
    else {
        panic!("a dry run removed");
    };
    assert_eq!(
        plan.changes,
        ["delete agent home/main and its files, with Hermes's own command"]
    );

    let removed = done(
        lab.engine
            .remove_agent(&alice(), &lab.name, &main, false, Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(
        removed,
        AgentRemoved::Deleted {
            kind: RuntimeKind::Hermes
        }
    );
    assert!(
        calls().ends_with("profile delete main --yes\n"),
        "{}",
        calls()
    );
    assert!(!lab.home.join(".hermes/profiles/main").exists());
    let names: Vec<String> = lab
        .engine
        .agents(&lab.name)
        .unwrap()
        .iter()
        .map(|a| a.name.to_string())
        .collect();
    assert_eq!(names, ["broken", "kept"]);
    let audit = lab.audit();
    assert!(audit.contains("agent rm run"), "{audit}");
    assert!(audit.contains("deleted"), "{audit}");

    // Hermes failing leaves the record, and says how it ended.
    std::fs::write(lab.home.join("hermes-fails"), "").unwrap();
    let err = lab
        .engine
        .remove_agent(
            &alice(),
            &lab.name,
            &"broken".parse().unwrap(),
            false,
            Confirm::Yes,
        )
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("exited with 3") && err.contains("its record stays"),
        "{err}"
    );
    std::fs::remove_file(lab.home.join("hermes-fails")).unwrap();

    // Hermes saying it deleted an agent it still lists leaves the record.
    std::fs::write(lab.home.join("hermes-keeps"), "").unwrap();
    let err = lab
        .engine
        .remove_agent(
            &alice(),
            &lab.name,
            &"kept".parse().unwrap(),
            false,
            Confirm::Yes,
        )
        .unwrap_err()
        .to_string();
    assert!(err.contains("still lists it"), "{err}");
    assert_eq!(lab.engine.agents(&lab.name).unwrap().len(), 2);
}

/// A sandbox with Hermes's stub installed and `agents` added, each with a
/// profile folder Hermes lists.
fn lab_with_profiles(lab: &Lab, agents: &[&str]) {
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    for a in agents {
        let dir = lab.home.join(".hermes/profiles").join(a);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.yaml"), "").unwrap();
        done(
            lab.engine
                .add_agent(&alice(), &lab.name, a.parse().unwrap(), Confirm::Yes)
                .unwrap(),
        );
    }
}

#[test]
fn removing_an_agent_removes_it_from_the_app_inventory() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    for keep_data in [false, true] {
        check_removed_agent_app_inventory(keep_data);
    }
}

fn check_removed_agent_app_inventory(keep_data: bool) {
    let lab = Lab::with_secrets(Box::new(crate::secrets::InMemory::default()));
    lab_with_profiles(&lab, &["main"]);
    grant_app_token(&lab, Confirm::Yes);
    let before = lab.engine.layout.read_policy("home").unwrap();
    let after = format!(
        "{before}\n[secrets.agents.main]\nenv = {{ MOBILE_APP_TOKEN = \"secret:home/app\" }}\n"
    );
    lab.engine
        .policy_edit(&alice(), &lab.name, &before, &after, Confirm::Yes)
        .unwrap();
    let names = || {
        lab.engine
            .app_agents()
            .unwrap()
            .agents
            .into_iter()
            .map(|agent| agent.agent)
            .collect::<Vec<_>>()
    };
    assert_eq!(names(), ["default", "main"]);
    assert!(lab.engine.app_endpoint(&lab.name, "main").is_ok());
    done(
        lab.engine
            .remove_agent(
                &alice(),
                &lab.name,
                &"main".parse().unwrap(),
                keep_data,
                Confirm::Yes,
            )
            .unwrap(),
    );
    assert_eq!(lab.home.join(".hermes/profiles/main").exists(), keep_data);
    assert!(lab.engine.agents(&lab.name).unwrap().is_empty());
    assert_eq!(
        names(),
        ["default"],
        "a deleted agent must leave the Agents tab"
    );
    assert!(lab.engine.app_endpoint(&lab.name, "main").is_err());
    assert!(lab.engine.app_endpoint(&lab.name, "default").is_ok());
}

#[test]
fn an_agent_added_before_the_login_chose_a_provider_is_said_to_have_none() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    let settings = lab.home.join(".hermes/config.yaml");
    let add = |a: &str| {
        done(
            lab.engine
                .add_agent(&alice(), &lab.name, a.parse().unwrap(), Confirm::Yes)
                .unwrap(),
        )
    };
    // Before the login: Hermes's own settings, which the new agent copies.
    std::fs::create_dir_all(lab.home.join(".hermes")).unwrap();
    std::fs::write(&settings, "model:\n  default: ''\n  provider: auto\n").unwrap();
    let early = add("early");
    assert_eq!(
        early.choose_provider.as_deref(),
        Some("hermes -p early model")
    );
    // After it, the new agent starts on the provider it chose.
    std::fs::write(
        &settings,
        "model:\n  default: gpt-5.5\n  provider: openai-codex\n",
    )
    .unwrap();
    assert_eq!(add("late").choose_provider, None);
    assert_eq!(
        std::fs::read_to_string(lab.home.join(".hermes/profiles/late/config.yaml")).unwrap(),
        "model:\n  default: gpt-5.5\n  provider: openai-codex\n"
    );
}

#[test]
fn a_delete_runs_with_the_gateway_stopped_and_a_half_deleted_agent_is_deleted_again() {
    use crate::runtime::ServiceName;
    use crate::service::fake::FakeServices;

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = std::rc::Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(std::rc::Rc::clone(&fake))));
    lab_with_profiles(&lab, &["writer", "reader", "other"]);
    let calls = || std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap();
    let rm = |a: &str| {
        lab.engine.remove_agent(
            &alice(),
            &lab.name,
            &a.parse().unwrap(),
            false,
            Confirm::Yes,
        )
    };
    let profile = |a: &str| lab.home.join(".hermes/profiles").join(a);
    // A gateway that runs owns every profile; the service manager stops
    // and starts it.
    let runs = lab.home.join("gateway-runs");
    std::fs::write(&runs, "").unwrap();

    // Without its service installed, enclos cannot stop it: Hermes's
    // delete stops halfway and the record stays, saying what is left.
    let err = rm("writer").unwrap_err().to_string();
    assert!(
        err.contains("exited with 1 and left its folder (~/.hermes/profiles/writer), which Hermes no longer lists; its record stays")
            && err.contains("`enclos agent rm home/writer` runs Hermes's delete again"),
        "{err}"
    );
    assert!(profile("writer").exists());
    assert_eq!(lab.engine.agents(&lab.name).unwrap().len(), 3);

    // Installed, as `sandbox start` leaves it, the gateway stops while
    // Hermes deletes, then is installed again.
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    fake.seed(gateway.as_str());
    let on = runs.clone();
    *fake.on_stop.borrow_mut() = Some(Box::new(move |l| {
        if l.service() == "gateway" {
            let _ = std::fs::remove_file(&on);
        }
    }));
    let on = runs.clone();
    *fake.on_start.borrow_mut() = Some(Box::new(move |l| {
        if l.service() == "gateway" {
            std::fs::write(&on, "").unwrap();
        }
    }));
    let Planned::DryRun(plan) = lab
        .engine
        .remove_agent(
            &alice(),
            &lab.name,
            &agent("reader"),
            false,
            Confirm::DryRun,
        )
        .unwrap()
    else {
        panic!("a dry run removed");
    };
    assert_eq!(
        plan.changes,
        [
            format!("stop service {gateway}"),
            "delete agent home/reader and its files, with Hermes's own command".to_owned(),
            format!("install service {gateway} again"),
        ]
    );
    let err = lab
        .engine
        .remove_agent(&alice(), &lab.name, &agent("reader"), false, Confirm::Ask)
        .unwrap_err();
    assert!(
        err.to_string().contains(
            "deleting agent home/reader and its files, its service gateway stopped meanwhile"
        ),
        "{err}"
    );
    // The half-deleted agent first: Hermes's delete runs again and
    // finishes it.
    for a in ["writer", "reader"] {
        assert_eq!(
            done(rm(a).unwrap()),
            AgentRemoved::Deleted {
                kind: RuntimeKind::Hermes
            }
        );
        assert!(!profile(a).exists());
        assert!(
            calls().ends_with(&format!("profile delete {a} --yes\n")),
            "{}",
            calls()
        );
    }
    assert_eq!(fake.stopped.borrow().len(), 2);
    let started: Vec<String> = fake
        .started
        .borrow()
        .iter()
        .map(|u| u.label.to_string())
        .collect();
    assert_eq!(started, [gateway.to_string()]);
    let args = fake.started.borrow()[0].args.clone();
    assert_eq!(
        args,
        ["launch", "home", "gateway"].map(std::ffi::OsString::from)
    );
    assert!(runs.exists(), "the gateway runs again");
    let audit = lab.audit();
    assert!(
        audit.contains("services remove") && audit.contains("services start"),
        "{audit}"
    );
    assert_eq!(
        lab.summary("services start"),
        format!("installed {gateway} again")
    );

    // A gateway that cannot start again: the agent is deleted all the
    // same, and enclos says how to start it.
    *fake.refuse.borrow_mut() = Some("gateway".to_owned());
    let err = rm("other").unwrap_err().to_string();
    assert!(
        err.contains("its gateway could not start again")
            && err.contains("`enclos sandbox start home` starts its services again")
            && err.contains("after deleting agent home/other and its files, and its record"),
        "{err}"
    );
    assert!(!profile("other").exists());
    assert!(lab.engine.agents(&lab.name).unwrap().is_empty());
}

#[test]
fn an_agent_added_while_the_gateway_runs_restarts_it_once_the_agent_exists() {
    use crate::runtime::ServiceName;
    use crate::service::fake::FakeServices;
    use std::cell::RefCell;
    use std::rc::Rc;

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(Rc::clone(&fake))));
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    // The stub's create makes the agent's folder from the built-in one's
    // settings.
    std::fs::create_dir_all(lab.home.join(".hermes")).unwrap();
    std::fs::write(lab.home.join(".hermes/config.yaml"), "").unwrap();
    let calls = || std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap_or_default();
    let plan = |a: &str| {
        let Planned::DryRun(plan) = lab
            .engine
            .add_agent(&alice(), &lab.name, agent(a), Confirm::DryRun)
            .unwrap()
        else {
            panic!("a dry run added");
        };
        plan.changes
    };
    // Each start of the gateway, with the agents whose folder it found:
    // Hermes's gateway serves only those.
    let starts: Rc<RefCell<Vec<Vec<String>>>> = Rc::default();
    let seen = Rc::clone(&starts);
    let profiles = lab.home.join(".hermes/profiles");
    *fake.on_start.borrow_mut() = Some(Box::new(move |l| {
        if l.service() == "gateway" {
            let mut found: Vec<String> = std::fs::read_dir(&profiles)
                .map(|d| {
                    d.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            found.sort();
            seen.borrow_mut().push(found);
        }
    }));

    // A stopped sandbox: nothing to restart, nothing to confirm.
    assert_eq!(
        plan("early"),
        [
            "run `hermes profile create early --clone-from default` in sandbox home under policy v2",
            "run `hermes -p early config set secrets.command.enabled false` in sandbox home under policy v2",
            "record agent home/early",
        ]
    );
    done(
        lab.engine
            .add_agent(&alice(), &lab.name, agent("early"), Confirm::Ask)
            .unwrap(),
    );
    assert!(fake.stopped.borrow().is_empty() && starts.borrow().is_empty());

    // Started, as `sandbox start` leaves it: the plan and the confirmation
    // say the gateway restarts, and asking runs nothing.
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    fake.seed(gateway.as_str());
    assert_eq!(
        plan("scout"),
        [
            "run `hermes profile create scout --clone-from default` in sandbox home under policy v2".to_owned(),
            "run `hermes -p scout config set secrets.command.enabled false` in sandbox home under policy v2".to_owned(),
            "record agent home/scout".to_owned(),
            format!("stop service {gateway}, which ends a chat in progress"),
            format!("install service {gateway} again, so that it serves agent home/scout"),
        ]
    );
    let before = calls();
    let err = lab
        .engine
        .add_agent(&alice(), &lab.name, agent("scout"), Confirm::Ask)
        .unwrap_err();
    assert!(matches!(err, Error::NeedsConfirmation { .. }), "{err}");
    assert!(
        err.to_string().starts_with(
            "adding agent home/scout, which restarts the sandbox's service gateway and so ends a chat in progress, needs confirmation"
        ),
        "{err}"
    );
    assert_eq!(calls(), before);
    assert!(fake.stopped.borrow().is_empty());

    // Confirmed: Hermes creates the agent, then the gateway stops and
    // starts again, finding it.
    done(
        lab.engine
            .add_agent(&alice(), &lab.name, agent("scout"), Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    assert_eq!(*starts.borrow(), [vec!["early", "scout"]]);
    assert!(fake.started.borrow().iter().any(|u| u.label == gateway));
    assert_eq!(
        lab.summary("services start"),
        format!("installed {gateway} again")
    );
    assert!(
        lab.audit().contains("for agent add home/scout"),
        "{}",
        lab.audit()
    );

    // An agent made inside the sandbox while the gateway ran is adopted,
    // and the gateway restarted for it too.
    std::fs::create_dir_all(lab.home.join(".hermes/profiles/inside")).unwrap();
    std::fs::write(lab.home.join(".hermes/profiles/inside/config.yaml"), "").unwrap();
    assert_eq!(
        plan("inside"),
        [
            "record agent home/inside, which Hermes already has in the sandbox".to_owned(),
            format!("stop service {gateway}, which ends a chat in progress"),
            format!("install service {gateway} again, so that it serves agent home/inside"),
        ]
    );
    done(
        lab.engine
            .add_agent(&alice(), &lab.name, agent("inside"), Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(starts.borrow().len(), 2);

    // A gateway that cannot start again: the agent stays added, and enclos
    // says how to start it.
    *fake.refuse.borrow_mut() = Some("gateway".to_owned());
    let err = lab
        .engine
        .add_agent(&alice(), &lab.name, agent("late"), Confirm::Yes)
        .unwrap_err();
    assert!(matches!(err, Error::FailedAfter { .. }), "{err}");
    let err = err.to_string();
    assert!(
        err.contains("its gateway could not start again")
            && err.contains("`enclos sandbox start home` starts its services again")
            && err.contains("after adding agent home/late"),
        "{err}"
    );
    assert!(
        lab.engine
            .agents(&lab.name)
            .unwrap()
            .iter()
            .any(|a| a.name == agent("late"))
    );
    // Stopped now: the next add restarts nothing.
    assert_eq!(plan("after").len(), 3);
}

#[test]
fn an_agent_imported_while_the_gateway_runs_restarts_it() {
    use crate::runtime::ServiceName;
    use crate::service::fake::FakeServices;

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = std::rc::Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(std::rc::Rc::clone(&fake))));
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    let archive = lab._dir.path().join("main.tar.gz");
    std::fs::write(&archive, b"an export").unwrap();
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    fake.seed(gateway.as_str());
    let import = |confirm| {
        lab.engine
            .import_agent(&alice(), &lab.name, agent("main"), &archive, confirm)
    };

    let Planned::DryRun(plan) = import(Confirm::DryRun).unwrap() else {
        panic!("a dry run imported");
    };
    assert_eq!(
        plan.changes[3..],
        [
            format!("stop service {gateway}, which ends a chat in progress"),
            format!("install service {gateway} again, so that it serves agent home/main"),
        ]
    );
    let err = import(Confirm::Ask).unwrap_err();
    assert!(
        err.to_string().starts_with(
            "importing agent home/main, which restarts the sandbox's service gateway and so ends a chat in progress, needs confirmation"
        ),
        "{err}"
    );
    assert!(!lab.home.join("hermes-calls").exists());
    done(import(Confirm::Yes).unwrap());
    assert!(
        std::fs::read_to_string(lab.home.join("hermes-calls"))
            .unwrap()
            .contains("profile import")
    );
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    assert!(fake.started.borrow().iter().any(|u| u.label == gateway));
    assert_eq!(
        lab.summary("services start"),
        format!("installed {gateway} again")
    );
}

#[test]
fn a_delete_hermes_leaves_to_purge_is_finished_with_its_purge() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    lab_with_profiles(&lab, &["main", "stuck"]);
    let calls = || std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap();
    let rm = |a: &str| {
        lab.engine.remove_agent(
            &alice(),
            &lab.name,
            &a.parse().unwrap(),
            false,
            Confirm::Yes,
        )
    };
    // Hermes 0.23.0: the profile deleted, exit 1, the purge named.
    std::fs::write(lab.home.join("identity-pending"), "").unwrap();
    assert_eq!(
        done(rm("main").unwrap()),
        AgentRemoved::Deleted {
            kind: RuntimeKind::Hermes
        }
    );
    assert!(
        calls().ends_with("profile delete main --yes\nprofile purge-identity main\n"),
        "{}",
        calls()
    );
    assert!(!lab.home.join(".hermes/profiles/main").exists());
    let names: Vec<String> = lab
        .engine
        .agents(&lab.name)
        .unwrap()
        .iter()
        .map(|a| a.name.to_string())
        .collect();
    assert_eq!(names, ["stuck"]);

    // A purge that fails keeps the record, and says how to finish.
    std::fs::write(lab.home.join("purge-fails"), "").unwrap();
    let err = rm("stuck").unwrap_err().to_string();
    assert!(
        err.contains(
            "`hermes profile purge-identity stuck`, which finishes its delete, exited with 1"
        ) && err.contains("enclos connect home -- hermes profile purge-identity stuck")
            && err.contains("its record stays"),
        "{err}"
    );
    assert_eq!(lab.engine.agents(&lab.name).unwrap().len(), 1);
    // Once it is finished by hand, nothing is left: the record goes.
    assert_eq!(
        done(rm("stuck").unwrap()),
        AgentRemoved::RecordOnly {
            kind: RuntimeKind::Hermes,
            files: "~/.hermes/profiles/stuck".into(),
            why: FilesKept::RuntimeLacksIt,
        }
    );
    assert!(lab.engine.agents(&lab.name).unwrap().is_empty());
}

#[test]
fn an_agent_is_imported_with_the_runtime_s_own_import_and_its_archive_recorded() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    // Larger than one read of the hashing buffer.
    let bytes: Vec<u8> = (0..200 * 1024).map(|i| (i % 251) as u8).collect();
    let archive = lab._dir.path().join("main-20261020.tar.gz");
    std::fs::write(&archive, &bytes).unwrap();
    let sha256 = crate::policy::sha256_hex(&bytes);
    let installers = lab.engine.layout.sandbox_dir("home").join("installers");
    let staged = installers.join(format!("agent-main.{}.tar.gz", std::process::id()));
    let planned = installers.join("agent-main.<pid>.tar.gz");
    let copies = || {
        std::fs::read_dir(&installers)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("agent-")
            })
            .count()
    };
    let main: AgentName = "main".parse().unwrap();

    // A dry run says what would happen and copies nothing.
    let Planned::DryRun(plan) = lab
        .engine
        .import_agent(&alice(), &lab.name, main.clone(), &archive, Confirm::DryRun)
        .unwrap()
    else {
        panic!("a dry run imported");
    };
    assert_eq!(
        plan.changes,
        [
            format!(
                "copy {} (sha256 {sha256} now) to a new file such as {}, beside the home of sandbox home, where the sandbox reads it and cannot write",
                archive.display(),
                planned.display()
            ),
            format!(
                "run `hermes profile import '{}' --name main` in sandbox home under policy v2: Hermes extracts the archive inside the sandbox",
                planned.display()
            ),
            "record agent home/main as imported from that archive".to_owned(),
        ]
    );
    assert_eq!(copies(), 0);
    assert!(!lab.home.join("hermes-calls").exists());

    // The runtime imports the staged copy inside the sandbox: the bytes
    // it reads are the archive's, and the copy goes once it served. The
    // archive and its hash are audited before the runtime runs, and
    // again with the record.
    let added = done(
        lab.engine
            .import_agent(&alice(), &lab.name, main.clone(), &archive, Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(added.agent.name, main);
    let Added::Imported {
        end,
        archive: imported,
        copy_left,
    } = &added.how
    else {
        panic!("not imported: {:?}", added.how);
    };
    assert_eq!(end.exit, 0);
    assert_eq!(
        (imported.path.as_path(), imported.sha256.as_str()),
        (archive.as_path(), sha256.as_str())
    );
    assert!(copy_left.is_none());
    assert_eq!(
        std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap(),
        format!(
            "profile import {} --name main\n-p main config set secrets.command.enabled false\n",
            staged.display()
        )
    );
    assert_eq!(
        std::fs::read(lab.home.join("imported-main")).unwrap(),
        bytes
    );
    assert!(!staged.exists());
    assert_eq!(lab.engine.agents(&lab.name).unwrap().len(), 1);
    // Read afresh each time: the audit log grows below.
    let outcome = |command: &str| {
        lab.engine
            .audit(None)
            .unwrap()
            .iter()
            .filter(|e| e.intent.command == command)
            .map(|e| e.finished.as_ref().unwrap().outcome.message.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        outcome("agent import"),
        [format!(
            "copied {} (sha256 {sha256}) to {}",
            archive.display(),
            staged.display()
        )]
    );
    // The import, then the copied `secrets.command` turned off.
    assert_eq!(outcome("agent import session").len(), 2);
    assert_eq!(
        outcome("agent add"),
        [format!(
            "imported from {} (sha256 {sha256})",
            archive.display()
        )]
    );
    // In that order: the copy is audited before the runtime runs.
    let commands: Vec<String> = lab
        .engine
        .audit(None)
        .unwrap()
        .into_iter()
        .map(|e| e.intent.command)
        .filter(|c| c.starts_with("agent "))
        .collect();
    assert_eq!(
        commands,
        [
            "agent import",
            "agent import session",
            "agent import session",
            "agent add"
        ]
    );

    // Refused before the archive is read: a known name, and a name that
    // is a command on the sandbox's PATH.
    let err = lab
        .engine
        .import_agent(&alice(), &lab.name, main.clone(), &archive, Confirm::Yes)
        .unwrap_err();
    assert!(err.to_string().contains("already has agent main"), "{err}");
    let missing = lab._dir.path().join("missing.tar.gz");
    let err = lab
        .engine
        .import_agent(
            &alice(),
            &lab.name,
            "curl".parse().unwrap(),
            &missing,
            Confirm::Yes,
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("command on the sandbox's PATH"),
        "{err}"
    );

    // An archive that is not a plain file of the user's own is refused.
    let other: AgentName = "other".parse().unwrap();
    let refused = |path: &Path, what: &str| {
        let err = lab
            .engine
            .import_agent(&alice(), &lab.name, other.clone(), path, Confirm::Yes)
            .unwrap_err();
        assert!(err.to_string().contains(what), "{what}: {err}");
    };
    refused(&missing, "missing.tar.gz");
    refused(&missing, "Name an export");
    refused(lab._dir.path(), "is not a file");
    let link = lab._dir.path().join("link.tar.gz");
    std::os::unix::fs::symlink(&archive, &link).unwrap();
    refused(&link, "is a link");
    let inside = lab.home.join("export.tar.gz");
    std::fs::write(&inside, &bytes).unwrap();
    refused(&inside, "under a sandbox's folder");
    // Also through a link in a parent folder, and through `..`: only
    // where the opened file really is counts.
    let linked = lab._dir.path().join("exports");
    std::os::unix::fs::symlink(&lab.home, &linked).unwrap();
    refused(&linked.join("export.tar.gz"), "under a sandbox's folder");
    let sandboxes = lab.engine.layout.sandboxes_dir();
    refused(
        &sandboxes.join("../sandboxes/home/home/export.tar.gz"),
        "under a sandbox's folder",
    );
    assert_eq!(
        std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap(),
        format!(
            "profile import {} --name main\n-p main config set secrets.command.enabled false\n",
            staged.display()
        )
    );

    // A failing import records nothing, leaves no copy, and says how
    // to delete what the runtime may have kept.
    std::fs::write(lab.home.join("hermes-fails"), "").unwrap();
    let err = lab
        .engine
        .import_agent(&alice(), &lab.name, other.clone(), &archive, Confirm::Yes)
        .unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("exit 3")
            && text.contains("enclos agent list home")
            && text.contains("hermes profile delete other --yes"),
        "{text}"
    );
    assert_eq!(copies(), 0);
    assert_eq!(lab.engine.agents(&lab.name).unwrap().len(), 1);
    // The copy is audited again, with its hash; no record is.
    let copied = outcome("agent import");
    assert_eq!(copied.len(), 2);
    assert!(
        copied[1].contains(&format!("(sha256 {sha256})")),
        "{copied:?}"
    );
    assert_eq!(outcome("agent add").len(), 1);
}

#[test]
fn an_install_with_unapplied_policy_edits_asks_first() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let file = lab.engine.layout.policy_file("home");
    let edited = std::fs::read_to_string(&file)
        .unwrap()
        .replace("allow_add = []", "allow_add = [\"example.com\"]");
    std::fs::write(&file, edited).unwrap();
    let err = lab.install(INSTALLS, Confirm::Ask).unwrap_err();
    assert!(matches!(err, Error::NeedsConfirmation { .. }), "{err}");
    assert!(err.to_string().contains("allow example.com"), "{err}");
    assert_eq!(lab.runtime(), None);
    let Planned::DryRun(plan) = lab.install(INSTALLS, Confirm::DryRun).unwrap() else {
        panic!("a dry run installed");
    };
    assert!(
        plan.changes.iter().any(|c| c == "also allow example.com"),
        "{plan:?}"
    );
    // Said yes: both apply.
    let end = done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    assert!(end.installed);
    assert!(lab.allows("example.com") && lab.allows("chatgpt.com"));
}

/// A sandbox with Hermes recorded as its runtime, and a way to make a
/// Hermes profile in its home as `hermes profile create` would.
fn with_hermes() -> (TempDir, Engine, SandboxName, impl Fn(&str)) {
    let (dir, engine, name) = with_sandbox_on(FakeBackend::available(BackendKind::Seatbelt));
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let mut record = engine.state.get(&name)?.unwrap();
                record.runtime = Some(RuntimeKind::Hermes);
                engine.state.put(lock, &record)?;
                Ok(())
            },
        )
        .unwrap();
    let profiles = engine.sandbox_home(&name).join(".hermes/profiles");
    let make = move |agent: &str| {
        std::fs::create_dir_all(profiles.join(agent)).unwrap();
        std::fs::write(profiles.join(agent).join("config.yaml"), "").unwrap();
    };
    (dir, engine, name, make)
}

fn compared(check: AgentCheck) -> AgentDiff {
    match check {
        AgentCheck::Compared(diff) => diff,
        AgentCheck::Unreadable(why) => panic!("unreadable: {why}"),
    }
}

fn agent(name: &str) -> AgentName {
    name.parse().unwrap()
}

#[test]
fn an_agent_made_inside_the_sandbox_is_reported_then_adopted() {
    let (_dir, engine, name, make) = with_hermes();
    make("scout");
    make("my_bot");
    let diff = compared(engine.check_agents(&name).unwrap());
    assert_eq!(diff.untracked, [agent("scout")]);
    assert_eq!(diff.untrackable, [RuntimeAgentName::new("my_bot").unwrap()]);
    assert!(diff.missing.is_empty());
    let err = engine
        .remove_agent(&alice(), &name, &agent("scout"), false, Confirm::Yes)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("enclos does not track agent `scout`, which Hermes has"),
        "{err}"
    );
    assert!(
        err.to_string().contains("or remove it with Hermes's own"),
        "{err}"
    );

    // The alias Hermes made for it is on the sandbox's PATH, which does
    // not count as a command the agent would shadow.
    let bin = engine.sandbox_home(&name).join(".local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("scout"), "#!/bin/sh\n").unwrap();
    let audited = engine.audit(None).unwrap().len();
    let Planned::DryRun(plan) = engine
        .add_agent(&alice(), &name, agent("scout"), Confirm::DryRun)
        .unwrap()
    else {
        panic!("a dry run adopted");
    };
    assert_eq!(
        plan.changes,
        ["record agent home/scout, which Hermes already has in the sandbox"]
    );
    assert!(engine.agents(&name).unwrap().is_empty());
    assert_eq!(engine.audit(None).unwrap().len(), audited);

    let added = done(
        engine
            .add_agent(&alice(), &name, agent("scout"), Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(added.how, Added::Adopted);
    assert_eq!(added.agent.name, agent("scout"));
    assert!(
        compared(engine.check_agents(&name).unwrap())
            .untracked
            .is_empty()
    );
    // Adopting runs nothing in the sandbox: one audit entry, the record's,
    // and no session (the fake backend could not have run one anyway).
    let entries = engine.audit(None).unwrap();
    assert_eq!(entries.len(), audited + 1);
    let last = entries.last().unwrap();
    assert_eq!(last.intent.command, "agent add");
    assert_eq!(last.intent.target.as_deref(), Some("home/scout"));
    let outcome = &last.finished.as_ref().unwrap().outcome;
    assert_eq!(outcome.result, AuditResult::Ok);
    assert_eq!(outcome.message, "adopted");
    assert!(engine.show_sandbox(&name).unwrap().sessions.is_empty());
}

#[test]
fn an_import_is_refused_before_anything_runs_and_a_dry_run_copies_nothing() {
    let (dir, engine, name, make) = with_hermes();
    make("scout");
    let archive = dir.path().join("scout.tar.gz");
    std::fs::write(&archive, b"an export").unwrap();
    // Refused before anything runs: the fake backend would fail.
    let err = engine
        .import_agent(
            &alice(),
            &name,
            "scout".parse().unwrap(),
            &archive,
            Confirm::Yes,
        )
        .unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("needs a fresh name") && text.contains("enclos agent add home/scout"),
        "{text}"
    );
    let err = engine
        .import_agent(
            &alice(),
            &name,
            "default".parse().unwrap(),
            &archive,
            Confirm::Yes,
        )
        .unwrap_err();
    assert!(err.to_string().contains("built-in agent"), "{err}");
    // A dry run of a fresh name copies nothing and makes no folder.
    let Planned::DryRun(plan) = engine
        .import_agent(
            &alice(),
            &name,
            "fresh".parse().unwrap(),
            &archive,
            Confirm::DryRun,
        )
        .unwrap()
    else {
        panic!("a dry run imported");
    };
    assert!(
        plan.changes[0].starts_with(&format!("copy {} (sha256 ", archive.display())),
        "{plan:?}"
    );
    assert_eq!(
        plan.changes[2],
        "record agent home/fresh as imported from that archive"
    );
    assert!(engine.agents(&name).unwrap().is_empty());
    assert!(
        !engine
            .layout
            .sandbox_dir("home")
            .join("installers")
            .exists()
    );
}

#[test]
fn an_import_preserves_the_exit_code_when_the_backend_is_unavailable() {
    let (dir, mut engine, name, _make) = with_hermes();
    engine.backends = vec![Box::new(FakeBackend::unavailable(
        BackendKind::Seatbelt,
        "this host cannot run the backend",
    ))];
    let archive = dir.path().join("fresh.tar.gz");
    std::fs::write(&archive, b"an export").unwrap();
    let err = engine
        .import_agent(&alice(), &name, agent("fresh"), &archive, Confirm::Yes)
        .unwrap_err();
    assert_eq!(err.exit_code(), crate::error::exit::REFUSED, "{err}");
    let text = err.to_string();
    assert!(
        text.contains("this host cannot run the backend")
            && text.contains("did not finish")
            && text.contains("Nothing was recorded")
            && text.contains("enclos agent add home/fresh"),
        "{text}"
    );
    assert!(engine.agents(&name).unwrap().is_empty());
    let installers = engine.layout.sandbox_dir("home").join("installers");
    assert_eq!(std::fs::read_dir(installers).unwrap().count(), 0);
}

#[test]
fn an_import_whose_session_fails_records_nothing_and_leaves_no_copy() {
    let (dir, engine, name, _make) = with_hermes();
    let archive = dir.path().join("fresh.tar.gz");
    std::fs::write(&archive, b"an export").unwrap();
    // The fake backend cannot start a session: the copy is made and
    // audited, then the session fails.
    let err = engine
        .import_agent(&alice(), &name, agent("fresh"), &archive, Confirm::Yes)
        .unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("did not finish")
            && text.contains("Nothing was recorded")
            && text.contains("enclos agent add home/fresh"),
        "{text}"
    );
    assert!(engine.agents(&name).unwrap().is_empty());
    let installers = engine.layout.sandbox_dir("home").join("installers");
    assert_eq!(std::fs::read_dir(&installers).unwrap().count(), 0);
    let entries = engine.audit(None).unwrap();
    let copied: Vec<_> = entries
        .iter()
        .filter(|e| e.intent.command == "agent import")
        .collect();
    assert_eq!(copied.len(), 1);
    let outcome = &copied[0].finished.as_ref().unwrap().outcome;
    assert_eq!(outcome.result, AuditResult::Ok);
    assert!(
        outcome.message.contains(&archive.display().to_string())
            && outcome.message.contains("(sha256 "),
        "{}",
        outcome.message
    );
    assert!(!entries.iter().any(|e| e.intent.command == "agent add"));
}

#[test]
fn an_import_is_refused_when_the_runtimes_agents_cannot_be_read() {
    let (dir, engine, name, _make) = with_hermes();
    // Something in the sandbox replaced ~/.hermes with a link.
    let home = engine.sandbox_home(&name);
    std::os::unix::fs::symlink(dir.path(), home.join(".hermes")).unwrap();
    let archive = dir.path().join("fresh.tar.gz");
    std::fs::write(&archive, b"an export").unwrap();
    let err = engine
        .import_agent(&alice(), &name, agent("fresh"), &archive, Confirm::Yes)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot tell whether agent fresh is already there"),
        "{err}"
    );
    assert!(
        !engine
            .layout
            .sandbox_dir("home")
            .join("installers")
            .exists()
    );
}

#[test]
fn an_agent_deleted_inside_the_sandbox_is_reported_missing() {
    let (_dir, engine, name, make) = with_hermes();
    for a in ["scout", "ranger", "half"] {
        make(a);
        done(
            engine
                .add_agent(&alice(), &name, agent(a), Confirm::Yes)
                .unwrap(),
        );
    }
    let profiles = engine.sandbox_home(&name).join(".hermes/profiles");
    // As `hermes profile delete` does: a tombstone, then the folder
    // removed. A delete that stopped halfway leaves the folder.
    for a in ["scout", "half"] {
        std::fs::create_dir_all(profiles.join(".deleted").join(a)).unwrap();
    }
    std::fs::remove_dir_all(profiles.join("scout")).unwrap();
    std::fs::remove_dir_all(profiles.join("ranger")).unwrap();
    let diff = compared(engine.check_agents(&name).unwrap());
    assert_eq!(
        diff.missing,
        [agent("half"), agent("ranger"), agent("scout")]
    );
    assert!(diff.untracked.is_empty());
    // What is left of the half-deleted one is Hermes's to delete: its
    // folder would refuse an agent of that name.
    let Planned::DryRun(plan) = engine
        .remove_agent(&alice(), &name, &agent("half"), false, Confirm::DryRun)
        .unwrap()
    else {
        panic!("a dry run plans");
    };
    assert_eq!(
        plan.changes,
        [
            "delete what is left of agent home/half (~/.hermes/profiles/half), which Hermes no longer lists, with Hermes's own command"
        ]
    );
    // `--keep-data` says what it leaves: the folder here, nothing there.
    let kept = |a: &str| match done(
        engine
            .remove_agent(&alice(), &name, &agent(a), true, Confirm::Yes)
            .unwrap(),
    ) {
        AgentRemoved::RecordOnly {
            why: FilesKept::Asked { left },
            ..
        } => left,
        other => panic!("{other:?}"),
    };
    assert_eq!(kept("half"), Ok(Leftover::Folder));
    assert_eq!(kept("scout"), Ok(Leftover::Nothing));
    // Nothing left to delete: removing it takes only the record, and
    // runs nothing in the sandbox (the fake backend would fail).
    assert_eq!(
        done(
            engine
                .remove_agent(&alice(), &name, &agent("ranger"), false, Confirm::Yes)
                .unwrap(),
        ),
        AgentRemoved::RecordOnly {
            kind: RuntimeKind::Hermes,
            files: "~/.hermes/profiles/ranger".into(),
            why: FilesKept::RuntimeLacksIt,
        }
    );
    assert!(engine.agents(&name).unwrap().is_empty());
}

#[test]
fn removing_an_agent_with_its_files_asks_first() {
    let (_dir, engine, name, make) = with_hermes();
    make("scout");
    done(
        engine
            .add_agent(&alice(), &name, agent("scout"), Confirm::Yes)
            .unwrap(),
    );
    let scout = agent("scout");
    let err = engine
        .remove_agent(&alice(), &name, &scout, false, Confirm::Ask)
        .unwrap_err();
    assert!(matches!(err, Error::NeedsConfirmation { .. }), "{err}");
    let Planned::DryRun(plan) = engine
        .remove_agent(&alice(), &name, &scout, false, Confirm::DryRun)
        .unwrap()
    else {
        panic!("a dry run plans");
    };
    assert_eq!(
        plan.changes,
        ["delete agent home/scout and its files, with Hermes's own command"]
    );
    // `--keep-data` needs no confirmation and leaves the files.
    let Planned::DryRun(plan) = engine
        .remove_agent(&alice(), &name, &scout, true, Confirm::DryRun)
        .unwrap()
    else {
        panic!("a dry run plans");
    };
    assert_eq!(
        plan.changes,
        ["remove the record of agent home/scout; its files stay (~/.hermes/profiles/scout)"]
    );
    assert_eq!(
        done(
            engine
                .remove_agent(&alice(), &name, &scout, true, Confirm::Ask)
                .unwrap(),
        ),
        AgentRemoved::RecordOnly {
            kind: RuntimeKind::Hermes,
            files: "~/.hermes/profiles/scout".into(),
            why: FilesKept::Asked {
                left: Ok(Leftover::Agent)
            },
        }
    );
    assert!(engine.agents(&name).unwrap().is_empty());
    assert!(
        engine
            .sandbox_home(&name)
            .join(".hermes/profiles/scout")
            .exists()
    );
}

#[test]
fn a_linked_hermes_folder_is_reported_unreadable_and_agent_add_refuses_to_guess() {
    let (_dir, engine, name, make) = with_hermes();
    make("scout");
    done(
        engine
            .add_agent(&alice(), &name, agent("scout"), Confirm::Yes)
            .unwrap(),
    );
    let hermes = engine.sandbox_home(&name).join(".hermes");
    let kept = engine.sandbox_home(&name).join("hermes-kept");
    std::fs::rename(&hermes, &kept).unwrap();
    std::os::unix::fs::symlink(&kept, &hermes).unwrap();
    let AgentCheck::Unreadable(why) = engine.check_agents(&name).unwrap() else {
        panic!("compared through a link");
    };
    assert_eq!(why.to_string(), "~/.hermes is a link");
    let audited = engine.audit(None).unwrap().len();
    let err = engine
        .add_agent(&alice(), &name, agent("ranger"), Confirm::Yes)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot read Hermes's agents in sandbox home (~/.hermes is a link)"),
        "{err}"
    );
    assert_eq!(engine.audit(None).unwrap().len(), audited);
    let err = engine
        .remove_agent(&alice(), &name, &agent("ranger"), false, Confirm::Yes)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("has no agent `ranger`, and enclos cannot read"),
        "{err}"
    );
    // Deleting a tracked agent's files would need the list; the record
    // alone can still go, since it is enclos's.
    let err = engine
        .remove_agent(&alice(), &name, &agent("scout"), false, Confirm::Yes)
        .unwrap_err();
    assert!(
        err.to_string().contains("cannot read Hermes's agents")
            && err.to_string().contains("--keep-data"),
        "{err}"
    );
    done(
        engine
            .remove_agent(&alice(), &name, &agent("scout"), true, Confirm::Yes)
            .unwrap(),
    );
    assert!(engine.agents(&name).unwrap().is_empty());
}

#[test]
fn the_check_compares_names_both_ways() {
    let tracked = |n: &str| AgentRecord {
        name: n.parse().unwrap(),
        created_at: "2026-01-02T03:04:05Z".parse().unwrap(),
    };
    let names = |names: &[&str]| -> Vec<RuntimeAgentName> {
        names
            .iter()
            .map(|n| RuntimeAgentName::new(n).unwrap())
            .collect()
    };
    let found = names(&["main", "scout", "a"]);
    let diff = AgentDiff::compare(&found, &[tracked("main"), tracked("gone")], None);
    assert_eq!(diff.untracked, [agent("scout")]);
    assert_eq!(diff.untrackable, [RuntimeAgentName::new("a").unwrap()]);
    assert_eq!(diff.missing, [agent("gone")]);
    assert!(!diff.is_clean());
    assert!(AgentDiff::compare(&found[..1], &[tracked("main")], None).is_clean());
    // A runtime that lists its built-in agent: never untracked.
    let both = names(&["main", "default"]);
    let default = crate::runtime::BuiltinAgent::new("default");
    assert!(AgentDiff::compare(&both, &[tracked("main")], Some(default)).is_clean());
}

/// An installer whose `hermes gateway run` starts a second process and
/// waits, writing both pids to `gateway-pids` in the home.
const GATEWAY: &str = "#!/bin/sh
mkdir -p \"$HOME/.local/bin\"
cat > \"$HOME/.local/bin/hermes\" <<'STUB'
#!/bin/sh
[ \"$3\" = gateway ] || exit 0
/bin/sleep 600 &
printf '%s\\n%s\\n' $! $$ > \"$HOME/gateway-pids.part\"
mv \"$HOME/gateway-pids.part\" \"$HOME/gateway-pids\"
exec /bin/sleep 600
STUB
chmod 700 \"$HOME/.local/bin/hermes\"
";

/// An installer whose `hermes gateway run` starts a second process,
/// writes both pids to `gateway-pids` in the home, and exits 0 a moment
/// later, leaving the second running.
const LEAVES: &str = "#!/bin/sh
mkdir -p \"$HOME/.local/bin\"
cat > \"$HOME/.local/bin/hermes\" <<'STUB'
#!/bin/sh
[ \"$3\" = gateway ] || exit 0
/bin/sleep 600 &
printf '%s\\n%s\\n' $! $$ > \"$HOME/gateway-pids.part\"
mv \"$HOME/gateway-pids.part\" \"$HOME/gateway-pids\"
/bin/sleep 1
exit 0
STUB
chmod 700 \"$HOME/.local/bin/hermes\"
";

/// A gateway that exits 75 on USR1, as Hermes's does.
const RESTARTS: &str = "#!/bin/sh
mkdir -p \"$HOME/.local/bin\" \"$HOME/.hermes\"
printf 'model: a\\n' > \"$HOME/.hermes/config.yaml\"
cat > \"$HOME/.local/bin/hermes\" <<'STUB'
#!/bin/sh
[ \"$3\" = gateway ] || exit 0
trap 'exit 75' USR1
: > \"$HOME/gateway-up\"
i=0
while [ $i -lt 600 ]; do /bin/sleep 0.1; i=$((i+1)); done
exit 0
STUB
chmod 700 \"$HOME/.local/bin/hermes\"
";

#[test]
fn a_service_restarts_once_its_runtime_settings_change() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(RESTARTS, Confirm::Yes).unwrap()).installed);
    let home = lab.home.clone();
    let edit = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !home.join("gateway-up").exists() {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(30),
                "no gateway"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        std::fs::write(home.join(".hermes/.env"), "TELEGRAM_BOT_TOKEN=x\n").unwrap();
    });
    let ended = std::sync::atomic::AtomicBool::new(false);
    let end = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    edit.join().unwrap();
    assert_eq!(end.exit, 75, "{end:?}");
    assert!(end.restarting, "{end:?}");
    assert_eq!(
        end.notes,
        ["~/.hermes/.env changed: asked the gateway service to restart"],
        "{end:?}"
    );
    let audit = lab.audit();
    assert!(audit.contains("service restart"), "{audit}");
    assert!(open_service_sessions(&lab).is_empty());
}

#[test]
fn a_settings_restart_that_could_not_be_recorded_is_asked_again() {
    use std::os::unix::fs::PermissionsExt;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(RESTARTS, Confirm::Yes).unwrap()).installed);
    let home = lab.home.clone();
    let audit = lab.engine.layout.audit_log();
    let edit = std::thread::spawn(move || {
        // The gateway runs, and `launch` has recorded it: the audit made
        // read-only fails the restart, not the start's own entry.
        let log = crate::audit::jsonl::JsonlAuditLog::new(&audit);
        let launched = || {
            use crate::audit::AuditLog;
            log.entries(&Default::default())
                .unwrap()
                .iter()
                .any(|e| e.intent.command == "launch" && e.finished.is_some())
        };
        let start = std::time::Instant::now();
        while !home.join("gateway-up").exists() || !launched() {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(30),
                "no gateway"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let mode = |m| std::fs::set_permissions(&audit, std::fs::Permissions::from_mode(m));
        mode(0o400).unwrap();
        std::fs::write(home.join(".hermes/.env"), "TELEGRAM_BOT_TOKEN=x\n").unwrap();
        // The failed attempt comes 5 to 9 s after the write.
        std::thread::sleep(std::time::Duration::from_secs(20));
        mode(0o600).unwrap();
        std::fs::write(home.join(".hermes/.env"), "TELEGRAM_BOT_TOKEN=y\n").unwrap();
    });
    let ended = std::sync::atomic::AtomicBool::new(false);
    let end = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    edit.join().unwrap();
    assert_eq!(end.exit, 75, "{end:?}");
    assert!(end.restarting, "{end:?}");
    assert!(
        end.notes.iter().any(|n| n.starts_with(
            "~/.hermes/.env changed, but the gateway service was not asked to restart"
        )),
        "{end:?}"
    );
    assert!(
        end.notes
            .contains(&"~/.hermes/.env changed: asked the gateway service to restart".to_owned()),
        "{end:?}"
    );
}

#[test]
fn a_restart_is_not_sent_while_a_session_is_recorded_under_the_lock() {
    use std::os::unix::process::CommandExt;
    let lab = Lab::new();
    let sleep = || {
        spawn_unmarked(
            std::process::Command::new("/bin/sleep")
                .arg("60")
                .process_group(0),
        )
        .unwrap()
    };
    let record = |child: &std::process::Child, kind| crate::model::session::SessionRecord {
        id: crate::model::session::SessionId(0),
        sandbox: lab.name.clone(),
        kind,
        service: None,
        version: 1,
        snapshot: crate::model::policy::SnapshotId("s".into()),
        compiled: None,
        pgid: Some(child.id()),
        root: crate::lifecycle::process::reference_of_child(child).unwrap(),
        cgroup: None,
        tracked: Vec::new(),
        started_at: crate::model::now(),
        ended_at: None,
    };
    // Stands for the service's program: USR1 ends a `sleep`.
    let mut service = sleep();
    let service_session = record(&service, crate::model::session::SessionKind::Service);
    let mut connected = sleep();
    {
        let lock = lab.engine.state.lock().unwrap();
        let sandbox = lab.engine.state.get(&lab.name).unwrap().unwrap();
        let session = record(&connected, crate::model::session::SessionKind::Interactive);
        lab.engine
            .state
            .start_session(&lock, &session, &sandbox)
            .unwrap();
    }
    let env = [crate::runtime::HomePath::new(".hermes/.env").unwrap()];
    let asked = lab
        .engine
        .ask_restart(
            &alice(),
            &service_session,
            crate::engine::restart::ProgramAt::Root,
            crate::runtime::Signal::Usr1,
            &env,
        )
        .unwrap();
    assert_eq!(asked, None);
    std::thread::sleep(Duration::from_millis(200));
    assert!(service.try_wait().unwrap().is_none(), "signalled");
    assert!(!lab.audit().contains("service restart"), "{}", lab.audit());

    connected.kill().unwrap();
    connected.wait().unwrap();
    let asked = answered(|| {
        lab.engine
            .ask_restart(
                &alice(),
                &service_session,
                crate::engine::restart::ProgramAt::Root,
                crate::runtime::Signal::Usr1,
                &env,
            )
            .unwrap()
    });
    assert_eq!(asked, Some(Ok(())));
    let status = service.wait().unwrap();
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(USR1)
    );
    assert!(lab.audit().contains("service restart"), "{}", lab.audit());
}

#[test]
fn an_exec_session_does_not_hold_back_a_settings_restart() {
    use std::os::unix::process::CommandExt;
    let lab = Lab::new();
    let sleep = || {
        spawn_unmarked(
            std::process::Command::new("/bin/sleep")
                .arg("60")
                .process_group(0),
        )
        .unwrap()
    };
    let record = |child: &std::process::Child, kind| crate::model::session::SessionRecord {
        id: crate::model::session::SessionId(0),
        sandbox: lab.name.clone(),
        kind,
        service: None,
        version: 1,
        snapshot: crate::model::policy::SnapshotId("s".into()),
        compiled: None,
        pgid: Some(child.id()),
        root: crate::lifecycle::process::reference_of_child(child).unwrap(),
        cgroup: None,
        tracked: Vec::new(),
        started_at: crate::model::now(),
        ended_at: None,
    };
    let mut service = sleep();
    let service_session = record(&service, crate::model::session::SessionKind::Service);
    // A script's command, running: nobody is in a setup or a TUI.
    let mut exec = sleep();
    {
        let lock = lab.engine.state.lock().unwrap();
        let sandbox = lab.engine.state.get(&lab.name).unwrap().unwrap();
        let session = record(&exec, crate::model::session::SessionKind::Exec);
        lab.engine
            .state
            .start_session(&lock, &session, &sandbox)
            .unwrap();
    }
    let env = [crate::runtime::HomePath::new(".hermes/.env").unwrap()];
    let asked = answered(|| {
        lab.engine
            .ask_restart(
                &alice(),
                &service_session,
                crate::engine::restart::ProgramAt::Root,
                crate::runtime::Signal::Usr1,
                &env,
            )
            .unwrap()
    });
    assert_eq!(asked, Some(Ok(())));
    let status = service.wait().unwrap();
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(USR1)
    );
    exec.kill().unwrap();
    exec.wait().unwrap();
}

#[test]
fn a_settings_restart_waits_until_no_one_is_connected() {
    use std::os::unix::process::CommandExt;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(RESTARTS, Confirm::Yes).unwrap()).installed);
    let mut setup = spawn_unmarked(
        std::process::Command::new("/bin/sleep")
            .arg("60")
            .process_group(0),
    )
    .unwrap();
    {
        let lock = lab.engine.state.lock().unwrap();
        let record = lab.engine.state.get(&lab.name).unwrap().unwrap();
        let session = crate::model::session::SessionRecord {
            id: crate::model::session::SessionId(0),
            sandbox: lab.name.clone(),
            kind: crate::model::session::SessionKind::Interactive,
            service: None,
            version: 1,
            snapshot: crate::model::policy::SnapshotId("s".into()),
            compiled: None,
            pgid: Some(setup.id()),
            root: crate::lifecycle::process::reference_of_child(&setup).unwrap(),
            cgroup: None,
            tracked: Vec::new(),
            started_at: crate::model::now(),
            ended_at: None,
        };
        lab.engine
            .state
            .start_session(&lock, &session, &record)
            .unwrap();
    }
    // Connected for longer than `SETTLE` after the change.
    let home = lab.home.clone();
    let edit = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !home.join("gateway-up").exists() {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(30),
                "no gateway"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        std::fs::write(home.join(".hermes/.env"), "TELEGRAM_BOT_TOKEN=x\n").unwrap();
        std::thread::sleep(std::time::Duration::from_secs(12));
        setup.kill().unwrap();
        setup.wait().unwrap();
        std::time::Instant::now()
    });
    let ended = std::sync::atomic::AtomicBool::new(false);
    let end = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    let returned = std::time::Instant::now();
    let left = edit.join().unwrap();
    assert!(returned > left, "restarted while someone was connected");
    assert_eq!(end.exit, 75, "{end:?}");
    assert!(end.restarting, "{end:?}");
}

/// A runtime whose gateway records whether it was launched in enclos's
/// terminal, and exits.
const RECORDS_TERMINAL: &str = "#!/bin/sh
mkdir -p \"$HOME/.local/bin\"
cat > \"$HOME/.local/bin/hermes\" <<'STUB'
#!/bin/sh
[ \"$3\" = gateway ] || exit 0
printf '%s' \"${ENCLOS_FAKE_IN_TERMINAL:-unset}\" > \"$HOME/in-terminal\"
STUB
chmod 700 \"$HOME/.local/bin/hermes\"
";

fn pids_in(file: &Path) -> Vec<u32> {
    std::fs::read_to_string(file)
        .unwrap()
        .lines()
        .map(|l| l.parse().unwrap())
        .collect()
}

fn assert_gone(pids: &[u32]) {
    for pid in pids {
        let running = crate::lifecycle::process::reference(*pid).unwrap();
        assert!(running.is_none(), "pid {pid} still runs");
    }
}

fn open_service_sessions(lab: &Lab) -> Vec<crate::model::session::SessionRecord> {
    lab.engine
        .state
        .sessions(&lab.name, true)
        .unwrap()
        .into_iter()
        .filter(|s| s.kind == crate::model::session::SessionKind::Service)
        .collect()
}

/// A process the session's program double-forks, in a group of its own
/// and with no parent, still holds the session's marker (ADR 0030).
/// With what the session recorded forgotten, so that only the marker
/// can tell: `show` lists it, `status` counts the session as running,
/// and `sandbox stop` ends it and removes the marker. Before markers it
/// was not even seen.
#[test]
fn stop_ends_a_process_that_left_its_session_by_a_double_fork() {
    use std::time::{Duration, Instant};

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let escape = "/usr/bin/perl -e 'use POSIX; exit if fork; POSIX::setsid(); exit if fork; \
            open(my $f, \">\", \"$ENV{HOME}/escaped\") or die; print $f $$; close $f; \
            exec(\"/bin/sleep\", \"600\")'; /bin/sleep 1";
    done(
        lab.engine
            .connect(
                &alice(),
                &lab.name,
                vec!["/bin/sh".into(), "-c".into(), escape.into()],
                Confirm::Yes,
            )
            .unwrap(),
    );
    let file = lab.home.join("escaped");
    let start = Instant::now();
    while !file.exists() && start.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let pid: u32 = std::fs::read_to_string(&file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let escaped = crate::lifecycle::process::reference(pid).unwrap().unwrap();

    let session = lab
        .engine
        .state
        .sessions(&lab.name, true)
        .unwrap()
        .into_iter()
        .find(|s| s.kind == crate::model::session::SessionKind::Interactive)
        .unwrap();
    assert_ne!(
        crate::lifecycle::process::group_of(pid).unwrap(),
        session.pgid,
        "the process did not leave the session's group"
    );
    lab.engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| Ok(lab.engine.state.track(lock, session.id, &[])?),
        )
        .unwrap();
    let view = lab.engine.show_sandbox(&lab.name).unwrap();
    let listed = view
        .sessions
        .iter()
        .any(|v| v.session.id == session.id && v.members.iter().any(|m| m.pid == pid));
    let status = lab.engine.status(Some(&lab.name)).unwrap();
    let gone = status.sandboxes[0].gone_sessions;

    let report = done(
        lab.engine
            .stop_sandbox(&alice(), &lab.name, Confirm::Yes)
            .unwrap(),
    );
    let survived = crate::lifecycle::process::is_same(&escaped).unwrap();
    if survived {
        // The test's own process, checked by pid and start time.
        let _ = crate::lifecycle::process::signal_process(
            &escaped,
            crate::lifecycle::process::Signal::Kill,
        );
    }
    assert!(!survived, "the double-forked process survived the stop");
    assert!(report.survivors.is_empty(), "{:?}", report.survivors);
    assert!(listed, "show did not list the process holding the marker");
    assert_eq!(gone, 0, "status found the session gone");
    let left: Vec<_> = std::fs::read_dir(lab.engine.markers(&lab.name))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(left.is_empty(), "markers left: {left:?}");
}

/// A member whose TERM handler forks a child and exits leaves an orphan
/// that neither its group nor its parent proves the session's. It holds
/// the marker, so the look after the first stop proves it, and it is
/// stopped too instead of surviving (ADR 0030).
#[test]
fn a_child_forked_while_stopping_is_stopped_through_its_marker() {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let forked = lab.home.join("forked");
    let script = format!(
        "trap '(/bin/sleep 600 & echo $! > \"{}\") ; exit 0' TERM; while :; do /bin/sleep 0.1; done",
        forked.display()
    );
    let mut command = std::process::Command::new("/bin/sh");
    command
        .args(["-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    let marker = lab.engine.new_marker(&lab.name).unwrap();
    let (mut child, marked) = marker.spawn(&mut command).unwrap();
    let root = crate::lifecycle::process::reference_of_child(&child).unwrap();
    lab.engine.name_marker(&lab.name, marked, &root).unwrap();
    let session = crate::model::session::SessionRecord {
        id: crate::model::session::SessionId(0),
        sandbox: lab.name.clone(),
        kind: crate::model::session::SessionKind::Interactive,
        service: None,
        version: 1,
        snapshot: crate::model::policy::SnapshotId("s".into()),
        compiled: None,
        pgid: Some(child.id()),
        root,
        cgroup: None,
        tracked: Vec::new(),
        started_at: crate::model::now(),
        ended_at: None,
    };

    let stopped = lab
        .engine
        .stop_marked(
            &session,
            Duration::from_millis(500),
            crate::lifecycle::stop::stop,
        )
        .unwrap();
    let _ = child.wait();
    let start = Instant::now();
    while !forked.exists() && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    let pid: u32 = std::fs::read_to_string(&forked)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let child_ref = crate::lifecycle::process::reference(pid).unwrap();
    let alive = child_ref.is_some();
    if let Some(child_ref) = child_ref {
        // The test's own child, checked by pid and start time.
        let _ = crate::lifecycle::process::signal_process(
            &child_ref,
            crate::lifecycle::process::Signal::Kill,
        );
    }
    assert!(!alive, "the forked child survived: {stopped:?}");
    assert!(
        matches!(stopped, crate::lifecycle::stop::Stopped::Clean),
        "{stopped:?}"
    );
}

#[test]
fn a_runtime_service_told_to_end_stops_its_runtime_and_records_the_end() {
    use std::time::{Duration, Instant};

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let _term = crate::engine::launch::TERM_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(GATEWAY, Confirm::Yes).unwrap()).installed);
    let pids_file = lab.home.join("gateway-pids");
    // TERM to this process, as the service manager's stop sends it to
    // `enclos launch`, once the runtime runs: `launch` must catch it,
    // not die of it.
    let markers = lab.engine.markers(&lab.name);
    let teller = {
        let pids_file = pids_file.clone();
        let markers = markers.clone();
        std::thread::spawn(move || {
            // The stub gateway runs, and `launch` has named its marker
            // after it.
            let named = || {
                std::fs::read_dir(&markers).is_ok_and(|mut files| {
                    files.any(|f| {
                        f.is_ok_and(|f| f.file_name().to_string_lossy().starts_with("root-"))
                    })
                })
            };
            let start = Instant::now();
            while !pids_file.exists() || !named() {
                assert!(
                    start.elapsed() < Duration::from_secs(30),
                    "the stub gateway did not start"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            // Who holds the service's marker while it runs (ADR 0030),
            // looked at before TERM and checked after the join.
            let held = crate::lifecycle::marker::holders(&markers);
            signal_hook::low_level::raise(signal_hook::consts::SIGTERM).unwrap();
            held
        })
    };
    let end = lab.engine.launch(&alice(), &lab.name, "gateway").unwrap();
    let held = teller.join().unwrap().unwrap();
    assert_eq!(held.len(), 1, "{held:?}");
    let holders = held.values().next().unwrap();
    for pid in pids_in(&pids_file) {
        assert!(
            holders.contains(&pid),
            "pid {pid} holds no marker: {held:?}"
        );
    }
    assert!(
        !holders.contains(&std::process::id()),
        "launch holds the marker"
    );
    assert_eq!(std::fs::read_dir(&markers).unwrap().count(), 0);
    // TERM ends `sleep` within the first grace period: KILL would show
    // as signal 9, after `STOP_GRACE`.
    assert_eq!(end.signal, Some(15), "{end:?}");
    assert_eq!(end.left, Left::Nothing, "{end:?}");
    assert_gone(&pids_in(&pids_file));
    assert!(open_service_sessions(&lab).is_empty());
    assert!(lab.audit().contains("service end"), "{}", lab.audit());
}

#[test]
fn what_a_runtime_service_leaves_running_is_stopped_when_it_exits() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(LEAVES, Confirm::Yes).unwrap()).installed);
    let ended = std::sync::atomic::AtomicBool::new(false);
    let end = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    assert_eq!(end.exit, 0, "{end:?}");
    // The service manager would start the service again: what this run
    // left would run beside the next.
    assert_eq!(end.left, Left::Nothing, "{end:?}");
    assert_gone(&pids_in(&lab.home.join("gateway-pids")));
    assert!(open_service_sessions(&lab).is_empty());
}

#[test]
fn a_launch_that_succeeds_after_one_that_failed_marks_the_sandbox_running() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(LEAVES, Confirm::Yes).unwrap()).installed);
    // As a `launch` that failed leaves it, for the service manager to
    // start it again.
    {
        let lock = lab.engine.state.lock().unwrap();
        let mut record = lab.engine.state.get(&lab.name).unwrap().unwrap();
        record.state = crate::model::sandbox::SandboxState::Failed {
            reason: "launch failed: for the test".into(),
        };
        lab.engine.state.put(&lock, &record).unwrap();
    }
    let ended = std::sync::atomic::AtomicBool::new(false);
    lab.engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    let sessions = lab.engine.state.sessions(&lab.name, false).unwrap();
    assert!(
        sessions
            .iter()
            .any(|s| s.kind == crate::model::session::SessionKind::Service)
    );
    assert_eq!(
        lab.engine.state.get(&lab.name).unwrap().unwrap().state,
        crate::model::sandbox::SandboxState::Running
    );
}

#[test]
fn a_service_is_never_launched_in_enclos_s_terminal() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(RECORDS_TERMINAL, Confirm::Yes).unwrap()).installed);
    // Even when `enclos launch` runs in one, as when run by hand: the
    // service outlives that terminal.
    let ended = std::sync::atomic::AtomicBool::new(false);
    let end = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    assert_eq!(end.exit, 0, "{end:?}");
    let seen = std::fs::read_to_string(lab.home.join("in-terminal")).unwrap();
    assert_eq!(seen, "false");
}

/// A runtime whose gateway records the service port it was given.
const RECORDS_SERVICE_PORT: &str = "#!/bin/sh
mkdir -p \"$HOME/.local/bin\"
cat > \"$HOME/.local/bin/hermes\" <<'STUB'
#!/bin/sh
[ \"$3\" = gateway ] || exit 0
printf '%s' \"${ENCLOS_FAKE_SERVICE_PORT:-unset}\" > \"$HOME/gateway-port\"
STUB
chmod 700 \"$HOME/.local/bin/hermes\"
";

/// A runtime whose gateway records its open-file limit, and whether a
/// variable of enclos's own environment reached it.
const RECORDS_LIMITS: &str = "#!/bin/sh
mkdir -p \"$HOME/.local/bin\"
cat > \"$HOME/.local/bin/hermes\" <<'STUB'
#!/bin/sh
[ \"$3\" = gateway ] || exit 0
printf '%s %s' \"$(ulimit -Hn)\" \"${CARGO_MANIFEST_DIR:-absent}\" > \"$HOME/gateway-limits\"
STUB
chmod 700 \"$HOME/.local/bin/hermes\"
";

/// A service and a session start under the policy's limits, and only
/// the sandbox's variables reach them through the shell that sets them.
#[test]
fn a_service_and_a_session_run_under_the_policys_limits() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(RECORDS_LIMITS, Confirm::Yes).unwrap()).installed);
    let before = lab.engine.layout.read_policy("home").unwrap();
    let after = format!("{before}\n[resources]\nopen_files = 64\n");
    lab.engine
        .policy_edit(&alice(), &lab.name, &before, &after, Confirm::Yes)
        .unwrap();
    let ended = std::sync::atomic::AtomicBool::new(false);
    let end = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    assert_eq!(end.exit, 0, "{end:?}");
    let seen = std::fs::read_to_string(lab.home.join("gateway-limits")).unwrap();
    assert_eq!(seen, "64 absent");
    let records = vec![
        "/bin/sh".into(),
        "-c".into(),
        "printf '%s %s' \"$(ulimit -Hn)\" \"${CARGO_MANIFEST_DIR:-absent}\" > \"$HOME/session-limits\"".into(),
    ];
    done(
        lab.engine
            .connect(&alice(), &lab.name, records, Confirm::Yes)
            .unwrap(),
    );
    let seen = std::fs::read_to_string(lab.home.join("session-limits")).unwrap();
    assert_eq!(seen, "64 absent");
}

/// A runtime whose gateway records the secret it was given as $TOKEN.
const RECORDS_TOKEN: &str = "#!/bin/sh
mkdir -p \"$HOME/.local/bin\"
cat > \"$HOME/.local/bin/hermes\" <<'STUB'
#!/bin/sh
[ \"$3\" = gateway ] || exit 0
printf '%s' \"${TOKEN:-unset}\" > \"$HOME/gateway-token\"
cat \"$HERMES_MANAGED_DIR/.env\" > \"$HOME/gateway-env\" 2>&1
STUB
chmod 700 \"$HOME/.local/bin/hermes\"
";

/// A service and a session read the secrets their policy grants as they
/// start: Hermes's gateway from the `.env` of a folder only its sandbox
/// reads, never in its environment, and a session as variables (ADR
/// 0034). With one missing from the store, neither starts; with the
/// store locked, the service does not, and the sandbox says why.
#[test]
fn a_service_and_a_session_get_the_secrets_their_policy_grants() {
    use crate::model::secret::{SecretRef, SecretValue};
    use crate::secrets::{InMemory, SecretStore};
    use std::os::unix::fs::PermissionsExt;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let store = std::rc::Rc::new(InMemory::default());
    let lab = Lab::with_secrets(Box::new(std::rc::Rc::clone(&store)));
    assert!(done(lab.install(RECORDS_TOKEN, Confirm::Yes).unwrap()).installed);
    let token: SecretRef = "home/token".parse().unwrap();
    let value = SecretValue::new("tok-123:a'b\\c".into()).unwrap();
    done(
        lab.engine
            .secret_set(&alice(), &token, Some(&value), Confirm::Yes)
            .unwrap(),
    );
    let before = lab.engine.layout.read_policy("home").unwrap();
    let after = format!("{before}\n[secrets]\nenv = {{ TOKEN = \"secret:home/token\" }}\n");
    lab.engine
        .policy_edit(&alice(), &lab.name, &before, &after, Confirm::Yes)
        .unwrap();

    let ended = std::sync::atomic::AtomicBool::new(false);
    let end = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    assert_eq!(end.exit, 0, "{end:?}");
    let seen = std::fs::read_to_string(lab.home.join("gateway-token")).unwrap();
    assert_eq!(seen, "unset", "the value is in the gateway's environment");
    let file = std::fs::read_to_string(lab.home.join("gateway-env")).unwrap();
    assert_eq!(file, "TOKEN=\"tok-123:a'b\\\\c\"\n");
    let folder = lab.engine.layout.sandbox_secrets_dir("home");
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&folder), 0o700);
    assert_eq!(mode(&folder.join(".env")), 0o600);

    let records = vec![
        "/bin/sh".into(),
        "-c".into(),
        "printf '%s' \"$TOKEN\" > \"$HOME/session-token\"".into(),
    ];
    done(
        lab.engine
            .connect(&alice(), &lab.name, records.clone(), Confirm::Yes)
            .unwrap(),
    );
    let session = lab.home.join("session-token");
    assert_eq!(std::fs::read_to_string(&session).unwrap(), "tok-123:a'b\\c");
    // A locked store: the gateway is not started, and the sandbox is
    // marked failed, saying why.
    store.1.set(true);
    let err = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap_err();
    assert!(matches!(err.root(), Error::SecretsLocked { .. }), "{err}");
    let record = lab.engine.state.get(&lab.name).unwrap().unwrap();
    assert!(
        matches!(&record.state, crate::model::sandbox::SandboxState::Failed { reason } if reason.contains("locked")),
        "{:?}",
        record.state
    );
    store.1.set(false);
    // Gone once the sandbox stops.
    done(
        lab.engine
            .stop_sandbox(&alice(), &lab.name, Confirm::Yes)
            .unwrap(),
    );
    assert!(!folder.exists());

    store.remove(&token).unwrap();
    std::fs::remove_file(&session).unwrap();
    let err = lab
        .engine
        .connect(&alice(), &lab.name, records, Confirm::Yes)
        .unwrap_err();
    assert!(matches!(err, Error::SecretMissing { .. }), "{err}");
    assert!(!session.exists(), "the session ran");
    let err = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap_err();
    assert!(err.to_string().contains("$TOKEN"), "{err}");

    // The grant taken out, a file an earlier start left (a crash, a
    // logout) goes as the gateway starts again with no secrets.
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join(".env"), "TOKEN=\"stale\"\n").unwrap();
    let now = lab.engine.layout.read_policy("home").unwrap();
    lab.engine
        .policy_edit(&alice(), &lab.name, &now, &before, Confirm::Yes)
        .unwrap();
    // The stub's `cat` of the file then fails: what it found is that.
    lab.engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    assert!(!folder.exists());
    let found = std::fs::read_to_string(lab.home.join("gateway-env")).unwrap();
    assert!(!found.contains("stale"), "{found}");
}

/// `enclos launch` writes the sandbox's and each agent's secrets files
/// from the file store as it does from the Keychain (ADR 0034, ADR 0036).
#[test]
fn launch_writes_the_secrets_files_from_the_file_store() {
    use crate::model::secret::{SecretRef, SecretValue};
    use crate::secrets::file::FileStore;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let store = FileStore::new(dir.path().join("secrets.json"));
    let lab = Lab::with_secrets(Box::new(store));
    assert!(done(lab.install(RECORDS_TOKEN, Confirm::Yes).unwrap()).installed);
    for (secret, value) in [("home/token", "tok-1"), ("home/main-bot", "123:bot")] {
        let secret: SecretRef = secret.parse().unwrap();
        let value = SecretValue::new(value.into()).unwrap();
        done(
            lab.engine
                .secret_set(&alice(), &secret, Some(&value), Confirm::Yes)
                .unwrap(),
        );
    }
    let before = lab.engine.layout.read_policy("home").unwrap();
    let granted = format!(
        "{before}\n[secrets]\nenv = {{ TOKEN = \"secret:home/token\" }}\n[secrets.agents.main]\nenv = {{ TELEGRAM_BOT_TOKEN = \"secret:home/main-bot\" }}\n"
    );
    lab.engine
        .policy_edit(&alice(), &lab.name, &before, &granted, Confirm::Yes)
        .unwrap();
    let ended = std::sync::atomic::AtomicBool::new(false);
    let end = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    assert_eq!(end.exit, 0, "{end:?}");
    assert_eq!(
        std::fs::read_to_string(lab.home.join("gateway-env")).unwrap(),
        "TOKEN=\"tok-1\"\n"
    );
    let file = lab.engine.layout.agent_secrets_file("home", "main");
    assert_eq!(
        std::fs::read_to_string(file).unwrap(),
        "TELEGRAM_BOT_TOKEN=\"123:bot\"\n"
    );
}

/// What the policy grants one agent goes to that agent's own file in
/// the secrets folder, never to the sandbox's `.env` every agent reads,
/// nor to a session (ADR 0036); it stays granted until the policy takes
/// it out, and the file goes with the grant.
#[test]
fn an_agents_secrets_go_to_a_file_of_its_own_and_to_no_session() {
    use crate::model::secret::{SecretRef, SecretValue};
    use crate::secrets::InMemory;
    use std::os::unix::fs::PermissionsExt;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let store = std::rc::Rc::new(InMemory::default());
    let lab = Lab::with_secrets(Box::new(std::rc::Rc::clone(&store)));
    assert!(done(lab.install(RECORDS_TOKEN, Confirm::Yes).unwrap()).installed);
    for (secret, value) in [("home/token", "tok-1"), ("home/main-bot", "123:bot")] {
        let secret: SecretRef = secret.parse().unwrap();
        let value = SecretValue::new(value.into()).unwrap();
        done(
            lab.engine
                .secret_set(&alice(), &secret, Some(&value), Confirm::Yes)
                .unwrap(),
        );
    }
    let before = lab.engine.layout.read_policy("home").unwrap();
    let granted = format!(
        "{before}\n[secrets]\nenv = {{ TOKEN = \"secret:home/token\" }}\n[secrets.agents.main]\nenv = {{ TELEGRAM_BOT_TOKEN = \"secret:home/main-bot\" }}\n"
    );
    lab.engine
        .policy_edit(&alice(), &lab.name, &before, &granted, Confirm::Yes)
        .unwrap();

    let ended = std::sync::atomic::AtomicBool::new(false);
    let end = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    assert_eq!(end.exit, 0, "{end:?}");
    let every = std::fs::read_to_string(lab.home.join("gateway-env")).unwrap();
    assert_eq!(
        every, "TOKEN=\"tok-1\"\n",
        "an agent's secret reached every agent"
    );
    let file = lab.engine.layout.agent_secrets_file("home", "main");
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "TELEGRAM_BOT_TOKEN=\"123:bot\"\n"
    );
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // A session gets the sandbox's secrets, not an agent's.
    let records = vec![
        "/bin/sh".into(),
        "-c".into(),
        "printf '%s' \"${TELEGRAM_BOT_TOKEN:-unset}\" > \"$HOME/session-bot\"".into(),
    ];
    done(
        lab.engine
            .connect(&alice(), &lab.name, records, Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(
        std::fs::read_to_string(lab.home.join("session-bot")).unwrap(),
        "unset"
    );

    // Granted to an agent, a secret is not removed, and the refusal
    // names the agent.
    let bot: SecretRef = "home/main-bot".parse().unwrap();
    let err = lab
        .engine
        .secret_rm(&alice(), &bot, Confirm::Yes)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("$TELEGRAM_BOT_TOKEN for agent main"),
        "{err}"
    );

    // The grant taken out, the agent's file goes at the next start; the
    // sandbox's stays.
    let ungranted = format!("{before}\n[secrets]\nenv = {{ TOKEN = \"secret:home/token\" }}\n");
    lab.engine
        .policy_edit(&alice(), &lab.name, &granted, &ungranted, Confirm::Yes)
        .unwrap();
    lab.engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    assert!(!file.exists());
    assert!(file.with_file_name(".env").exists());

    // A value no secrets file can hold, granted to an agent: refused
    // before anything is written, the sandbox's file kept as it was.
    let bad: SecretRef = "home/main-bot".parse().unwrap();
    let value = SecretValue::new("a${b}".into()).unwrap();
    done(
        lab.engine
            .secret_set(&alice(), &bad, Some(&value), Confirm::Yes)
            .unwrap(),
    );
    let env = file.with_file_name(".env");
    std::fs::write(&env, "KEPT=\"1\"\n").unwrap();
    lab.engine
        .policy_edit(&alice(), &lab.name, &ungranted, &granted, Confirm::Yes)
        .unwrap();
    let err = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap_err();
    assert!(
        matches!(err.root(), Error::SecretsFileRefused { .. }),
        "{err}"
    );
    assert!(!file.exists());
    assert_eq!(std::fs::read_to_string(&env).unwrap(), "KEPT=\"1\"\n");
}

/// `runtime configure` with settings only: the agent reads its own
/// secrets, and each setting names a secret only as a `${VAR}` the
/// policy grants it, never as the secret (ADR 0036).
#[test]
fn an_agent_is_given_settings_that_name_its_secrets() {
    use crate::engine::Setting;
    use crate::model::secret::{SecretRef, SecretValue};
    use crate::secrets::InMemory;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let store = std::rc::Rc::new(InMemory::default());
    let lab = Lab::with_secrets(Box::new(std::rc::Rc::clone(&store)));
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    let calls = || std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap_or_default();
    let set = |settings: &[&str]| {
        let settings: Vec<Setting> = settings.iter().map(|s| s.parse().unwrap()).collect();
        lab.engine
            .configure_agent(&alice(), &lab.name, None, None, &settings, Confirm::Yes)
    };
    // Nothing asked: the agent reads its own secrets, and only that.
    let configured = done(set(&[]).unwrap());
    assert_eq!(configured.agent.as_str(), "default");
    assert!(configured.settings.is_empty() && configured.channel.is_none());
    assert_eq!(calls().lines().count(), 3, "{}", calls());
    assert!(calls().contains("-p default config set secrets.command.enabled true"));

    // A secret named by a variable the policy does not grant: refused,
    // saying how to grant it, and nothing runs.
    let runs = calls().lines().count();
    let err = set(&["platforms.discord.token=${DISCORD_BOT_TOKEN}"]).unwrap_err();
    assert!(
        err.to_string()
            .contains("grants agent default no $DISCORD_BOT_TOKEN")
            && err.to_string().contains("[secrets.agents.default]"),
        "{err}"
    );
    // A secret written as itself, where the name says it is one.
    let err = set(&["platforms.discord.token=123:abc"]).unwrap_err();
    assert!(err.to_string().contains("looks like a secret"), "{err}");
    assert_eq!(calls().lines().count(), runs, "{}", calls());

    // Granted to the agent: set as written, the value never in a command.
    let token: SecretRef = "home/discord".parse().unwrap();
    let value = SecretValue::new("999:discord".into()).unwrap();
    done(
        lab.engine
            .secret_set(&alice(), &token, Some(&value), Confirm::Yes)
            .unwrap(),
    );
    let before = lab.engine.layout.read_policy("home").unwrap();
    let after = format!(
        "{before}\n[secrets.agents.default]\nenv = {{ DISCORD_BOT_TOKEN = \"secret:home/discord\" }}\n"
    );
    lab.engine
        .policy_edit(&alice(), &lab.name, &before, &after, Confirm::Yes)
        .unwrap();
    let configured = done(
        set(&[
            "platforms.discord.token=${DISCORD_BOT_TOKEN}",
            "DISCORD_ALLOWED_USERS=111",
        ])
        .unwrap(),
    );
    assert_eq!(
        configured.settings,
        ["platforms.discord.token", "DISCORD_ALLOWED_USERS"]
    );
    assert!(
        calls().ends_with(
            "-p default config set platforms.discord.token ${DISCORD_BOT_TOKEN}\n-p default config set DISCORD_ALLOWED_USERS 111\n"
        ),
        "{}",
        calls()
    );
    assert!(!calls().contains("999:discord"));
}

/// What the channel tests read of a bot `runtime configure` set up.
#[derive(Debug)]
struct Bot {
    agent: crate::runtime::RuntimeAgentName,
    token: String,
    answers: Vec<crate::model::channel::ChannelUser>,
    reachable: bool,
}

/// `runtime configure --channel`, with no other setting.
#[allow(clippy::too_many_arguments)]
fn configure_channel(
    engine: &Engine,
    by: &crate::model::audit::Actor,
    name: &SandboxName,
    agent: Option<&crate::model::agent::AgentName>,
    channel: crate::model::channel::Channel,
    token: Option<String>,
    answers: &[crate::model::channel::ChannelUser],
    confirm: Confirm,
) -> crate::error::Result<Planned<Bot>> {
    let request = crate::engine::ChannelRequest {
        channel,
        token,
        answers: answers.to_vec(),
    };
    Ok(
        match engine.configure_agent(by, name, agent, Some(request), &[], confirm)? {
            Planned::DryRun(plan) => Planned::DryRun(plan),
            Planned::Done(done) => {
                let Some(crate::engine::ChannelSet::Bot {
                    token,
                    answers,
                    reachable,
                    ..
                }) = done.channel
                else {
                    panic!("a bot was asked for: {:?}", done.channel);
                };
                Planned::Done(Bot {
                    agent: done.agent,
                    token,
                    answers,
                    reachable,
                })
            }
        },
    )
}

/// The built-in agent's bot is set up with the runtime's own commands,
/// once the policy grants it its token (ADR 0036); the value goes into
/// no command.
#[test]
fn a_channel_is_set_up_with_the_runtimes_commands_once_its_token_is_granted() {
    use crate::model::channel::{Channel, ChannelUser};
    use crate::model::secret::{SecretRef, SecretValue};
    use crate::secrets::InMemory;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let store = std::rc::Rc::new(InMemory::default());
    let lab = Lab::with_secrets(Box::new(std::rc::Rc::clone(&store)));
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    let calls = || std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap_or_default();
    let users: Vec<ChannelUser> = vec!["111".parse().unwrap(), "222".parse().unwrap()];
    let configure = |users: &[ChannelUser], confirm| {
        configure_channel(
            &lab.engine,
            &alice(),
            &lab.name,
            None,
            Channel::Telegram,
            None,
            users,
            confirm,
        )
    };

    let err = configure(&users, Confirm::Yes).unwrap_err();
    assert!(
        err.to_string().contains("enclos secret set home/telegram"),
        "{err}"
    );
    let err = configure(&[], Confirm::Yes).unwrap_err();
    assert!(err.to_string().contains("--allow-user"), "{err}");
    assert!(!calls().contains("config set"), "{}", calls());

    let token: SecretRef = "home/telegram".parse().unwrap();
    let value = SecretValue::new("123:tok".into()).unwrap();
    done(
        lab.engine
            .secret_set(&alice(), &token, Some(&value), Confirm::Yes)
            .unwrap(),
    );
    let before = lab.engine.layout.read_policy("home").unwrap();
    // Granted to the whole sandbox, it would reach every agent and win
    // over each one's own (ADR 0036): refused, saying where it goes.
    let sandbox_wide =
        format!("{before}\n[secrets]\nenv = {{ TELEGRAM_BOT_TOKEN = \"secret:home/telegram\" }}\n");
    let err = lab
        .engine
        .policy_edit(&alice(), &lab.name, &before, &sandbox_wide, Confirm::Yes)
        .unwrap_err();
    assert!(
        matches!(&err, Error::Policy(e) if e.is_refused())
            && err.to_string().contains("[secrets.agents.default]"),
        "{err}"
    );
    assert!(!calls().contains("config set"), "{}", calls());
    let after = format!(
        "{before}\n[secrets.agents.default]\nenv = {{ TELEGRAM_BOT_TOKEN = \"secret:home/telegram\" }}\n"
    );
    lab.engine
        .policy_edit(&alice(), &lab.name, &before, &after, Confirm::Yes)
        .unwrap();

    // A token Hermes's own setup left in plain text in the home is
    // refused until its line goes, though the policy grants one too.
    let env = lab.home.join(".hermes/.env");
    std::fs::create_dir_all(env.parent().unwrap()).unwrap();
    std::fs::write(
        &env,
        "TELEGRAM_ALLOWED_USERS=1\nTELEGRAM_BOT_TOKEN=999:plain\n",
    )
    .unwrap();
    let err = configure(&users, Confirm::Yes).unwrap_err();
    assert!(
        err.to_string()
            .contains("holds TELEGRAM_BOT_TOKEN in plain text"),
        "{err}"
    );
    assert!(!calls().contains("config set"), "{}", calls());
    std::fs::write(&env, "TELEGRAM_ALLOWED_USERS=1\n").unwrap();

    let Planned::DryRun(plan) = configure(&users, Confirm::DryRun).unwrap() else {
        panic!("a dry run configured the channel");
    };
    assert_eq!(plan.changes.len(), 6, "{plan:?}");
    // The agent reads its own secrets file, then the token by name.
    let file = lab.engine.layout.agent_secrets_file("home", "default");
    assert!(
        plan.changes[0].contains("secrets.command.command")
            && plan.changes[0].contains(&file.display().to_string()),
        "{plan:?}"
    );
    assert!(
        plan.changes[4].contains("platforms.telegram.token '${TELEGRAM_BOT_TOKEN}'"),
        "{plan:?}"
    );
    assert!(!calls().contains("config set"), "{}", calls());

    // Each person once.
    let twice: Vec<ChannelUser> = ["222", "111", "222"]
        .iter()
        .map(|u| u.parse().unwrap())
        .collect();
    let set = done(configure(&twice, Confirm::Yes).unwrap());
    assert_eq!(set.token, "TELEGRAM_BOT_TOKEN");
    assert_eq!(set.answers, users);
    assert!(
        set.reachable,
        "the assistant template reaches the public web"
    );
    assert_eq!(set.agent.as_str(), "default");
    // Its secrets file, then who it answers, the bot turned on last.
    assert!(
        calls().ends_with(&format!(
            "-p default config set secrets.command.command cat '{}'\n-p default config set secrets.command.override_existing true\n-p default config set secrets.command.enabled true\n-p default config set TELEGRAM_ALLOWED_USERS 111,222\n-p default config set platforms.telegram.token ${{TELEGRAM_BOT_TOKEN}}\n-p default config set platforms.telegram.enabled true\n",
            file.display()
        )),
        "{}",
        calls()
    );
    assert!(!calls().contains("123:tok"));
    let configured = |lab: &Lab| {
        lab.engine
            .audit(None)
            .unwrap()
            .iter()
            .filter(|e| e.intent.command == "runtime configure")
            .count()
    };
    assert_eq!(configured(&lab), 6, "{}", lab.audit());

    // A variable of another name: refused while the usual one is
    // granted too, which Hermes would read first.
    let usual = lab.engine.layout.read_policy("home").unwrap();
    let both = usual.replace(
        "TELEGRAM_BOT_TOKEN = ",
        "TELEGRAM_BOT_TOKEN_MAIN = \"secret:home/telegram\", TELEGRAM_BOT_TOKEN = ",
    );
    lab.engine
        .policy_edit(&alice(), &lab.name, &usual, &both, Confirm::Yes)
        .unwrap();
    let named = |token: &str| {
        configure_channel(
            &lab.engine,
            &alice(),
            &lab.name,
            None,
            Channel::Telegram,
            Some(token.to_owned()),
            &users,
            Confirm::Yes,
        )
    };
    let runs = calls().lines().count();
    let err = named("TELEGRAM_BOT_TOKEN_MAIN").unwrap_err();
    assert!(
        err.to_string()
            .contains("also gives agent default $TELEGRAM_BOT_TOKEN"),
        "{err}"
    );
    // Granted alone, it sets the bot up; a token Hermes's setup left in
    // the home under the usual name is refused for it too.
    let alone = usual.replace("TELEGRAM_BOT_TOKEN = ", "TELEGRAM_BOT_TOKEN_MAIN = ");
    lab.engine
        .policy_edit(&alice(), &lab.name, &both, &alone, Confirm::Yes)
        .unwrap();
    std::fs::write(&env, "TELEGRAM_BOT_TOKEN=999:plain\n").unwrap();
    let err = named("TELEGRAM_BOT_TOKEN_MAIN").unwrap_err();
    assert!(
        err.to_string()
            .contains("holds TELEGRAM_BOT_TOKEN in plain text"),
        "{err}"
    );
    assert_eq!(calls().lines().count(), runs, "{}", calls());
    std::fs::write(&env, "").unwrap();
    let set = done(named("TELEGRAM_BOT_TOKEN_MAIN").unwrap());
    assert_eq!(set.token, "TELEGRAM_BOT_TOKEN_MAIN");
    assert!(
        calls().contains("${TELEGRAM_BOT_TOKEN_MAIN}"),
        "{}",
        calls()
    );
    for bad in ["1BAD", "A}B", "PATH"] {
        let err = named(bad).unwrap_err();
        assert!(
            err.to_string().contains("cannot hold the bot's token"),
            "{err}"
        );
    }
    lab.engine
        .policy_edit(&alice(), &lab.name, &alone, &usual, Confirm::Yes)
        .unwrap();

    // A command that fails stops the rest, and a later one names what
    // ran before it.
    std::fs::write(lab.home.join("hermes-fails"), "").unwrap();
    let runs = calls().lines().count();
    let err = configure(&users, Confirm::Yes).unwrap_err();
    assert!(err.to_string().contains("exited with 3"), "{err}");
    assert!(!matches!(err, Error::FailedAfter { .. }), "{err}");
    assert_eq!(calls().lines().count(), runs + 1, "{}", calls());
    std::fs::remove_file(lab.home.join("hermes-fails")).unwrap();
    std::fs::write(lab.home.join("hermes-token-fails"), "").unwrap();
    let err = configure(&users, Confirm::Yes).unwrap_err();
    assert!(matches!(err, Error::FailedAfter { .. }), "{err}");
    assert!(err.to_string().contains("TELEGRAM_ALLOWED_USERS"), "{err}");
    assert!(!calls().ends_with("enabled true\n"), "{}", calls());
    std::fs::remove_file(lab.home.join("hermes-token-fails")).unwrap();

    // Under an allowlist that leaves Telegram out: set up, and said.
    let before = lab.engine.layout.read_policy("home").unwrap();
    let after = before.replace("[network]\n", "[network]\nmode = \"allowlist\"\n");
    lab.engine
        .policy_edit(&alice(), &lab.name, &before, &after, Confirm::Yes)
        .unwrap();
    let Planned::DryRun(plan) = configure(&users, Confirm::DryRun).unwrap() else {
        panic!("a dry run configured the channel");
    };
    assert!(
        plan.changes
            .last()
            .unwrap()
            .contains("enclos policy allow home api.telegram.org"),
        "{plan:?}"
    );
    assert!(!done(configure(&users, Confirm::Yes).unwrap()).reachable);
    done(
        lab.engine
            .policy_allow(&alice(), &lab.name, "api.telegram.org", Confirm::Yes)
            .unwrap(),
    );
    assert!(done(configure(&users, Confirm::Yes).unwrap()).reachable);
}

/// The app channel gives the plugin the public key the bridge signs
/// runtime-approval decisions with (ADR 0060): made by the first run that
/// needs it, the user's alone, kept after, and named, not made, by a dry
/// run. (A whole `runtime configure --channel app` here would need a socket
/// path shorter than a test's folder gives on macOS.)
#[test]
fn the_app_channel_gives_the_plugin_the_bridges_approval_key() {
    let (_dir, engine) = super::engine_with(Vec::new());
    let key = engine.app_approval_key_path();
    let named = engine.app_approval_public_key(Confirm::DryRun).unwrap();
    assert!(named.contains("made when this runs"), "{named}");
    assert!(!key.exists());
    std::fs::create_dir_all(key.parent().unwrap()).unwrap();
    let public = engine.app_approval_public_key(Confirm::Yes).unwrap();
    assert_eq!(
        std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        public,
        crate::bridge::keys::approval_key(&key)
            .unwrap()
            .public_text()
    );
    // Again, and in a dry run: the same key, never a new one the plugins
    // would not know.
    assert_eq!(
        engine.app_approval_public_key(Confirm::Yes).unwrap(),
        public
    );
    assert_eq!(
        engine.app_approval_public_key(Confirm::DryRun).unwrap(),
        public
    );
}

/// A token granted only by the pending policy waits for it: nothing
/// runs before `policy apply`.
#[test]
fn a_channel_whose_token_is_only_pending_is_refused() {
    use crate::model::channel::{Channel, ChannelUser};
    use crate::model::secret::{SecretRef, SecretValue};
    use crate::secrets::InMemory;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let store = std::rc::Rc::new(InMemory::default());
    let lab = Lab::with_secrets(Box::new(std::rc::Rc::clone(&store)));
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    let token: SecretRef = "home/telegram".parse().unwrap();
    let value = SecretValue::new("123:tok".into()).unwrap();
    done(
        lab.engine
            .secret_set(&alice(), &token, Some(&value), Confirm::Yes)
            .unwrap(),
    );
    // A session under rules the grant changes keeps it pending.
    let sleeping = super::sandbox::Sleeping::new();
    let mut session = super::sandbox::session_of(&lab.engine, &lab.name, sleeping.process());
    session.compiled = Some("/compiled/at-launch.sb".into());
    super::sandbox::put(&lab.engine, &session);
    let before = lab.engine.layout.read_policy("home").unwrap();
    let after = format!(
        "{before}\n[secrets.agents.default]\nenv = {{ TELEGRAM_BOT_TOKEN = \"secret:home/telegram\" }}\n"
    );
    lab.engine
        .policy_edit(&alice(), &lab.name, &before, &after, Confirm::Ask)
        .unwrap();
    let users: Vec<ChannelUser> = vec!["111".parse().unwrap()];
    let err = configure_channel(
        &lab.engine,
        &alice(),
        &lab.name,
        None,
        Channel::Telegram,
        None,
        &users,
        Confirm::Yes,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("enclos policy apply home"),
        "{err}"
    );
    let calls = std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap_or_default();
    assert!(!calls.contains("config set"), "{calls}");
    drop(sleeping);
}

/// An agent's own bot (ADR 0036): set up for an agent the sandbox has,
/// its token granted to that agent alone, and read from that agent's
/// secrets file; the built-in agent's grant is not that agent's.
#[test]
fn an_agent_is_given_a_bot_of_its_own() {
    use crate::model::channel::{Channel, ChannelUser};
    use crate::model::secret::{SecretRef, SecretValue};
    use crate::secrets::InMemory;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let store = std::rc::Rc::new(InMemory::default());
    let lab = Lab::with_secrets(Box::new(std::rc::Rc::clone(&store)));
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    let main: crate::model::agent::AgentName = "main".parse().unwrap();
    let users: Vec<ChannelUser> = vec!["111".parse().unwrap()];
    let configure = |agent: &crate::model::agent::AgentName| {
        configure_channel(
            &lab.engine,
            &alice(),
            &lab.name,
            Some(agent),
            Channel::Telegram,
            None,
            &users,
            Confirm::Yes,
        )
    };
    // Not an agent of the sandbox yet: refused, saying how to add it.
    let err = configure(&main).unwrap_err();
    assert!(
        err.to_string().contains("enclos agent add home/main"),
        "{err}"
    );
    done(
        lab.engine
            .add_agent(&alice(), &lab.name, main.clone(), Confirm::Yes)
            .unwrap(),
    );
    let bot: SecretRef = "home/main-telegram".parse().unwrap();
    let value = SecretValue::new("123:main".into()).unwrap();
    done(
        lab.engine
            .secret_set(&alice(), &bot, Some(&value), Confirm::Yes)
            .unwrap(),
    );
    // Granted to the built-in agent only: not main's, and the message
    // names main's section and a secret of its own.
    let before = lab.engine.layout.read_policy("home").unwrap();
    let to_default = format!(
        "{before}\n[secrets.agents.default]\nenv = {{ TELEGRAM_BOT_TOKEN = \"secret:home/main-telegram\" }}\n"
    );
    lab.engine
        .policy_edit(&alice(), &lab.name, &before, &to_default, Confirm::Yes)
        .unwrap();
    let err = configure(&main).unwrap_err();
    assert!(
        err.to_string()
            .contains("gives agent main no $TELEGRAM_BOT_TOKEN")
            && err.to_string().contains("[secrets.agents.main]")
            && err
                .to_string()
                .contains("enclos secret set home/main-telegram"),
        "{err}"
    );
    let to_main = to_default.replace("[secrets.agents.default]", "[secrets.agents.main]");
    lab.engine
        .policy_edit(&alice(), &lab.name, &to_default, &to_main, Confirm::Yes)
        .unwrap();
    let set = done(configure(&main).unwrap());
    assert_eq!(set.agent.as_str(), "main");
    let calls = std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap();
    let file = lab.engine.layout.agent_secrets_file("home", "main");
    assert!(
        calls.contains(&format!(
            "-p main config set secrets.command.command cat '{}'\n",
            file.display()
        )),
        "{calls}"
    );
    assert!(
        calls.ends_with("-p main config set platforms.telegram.enabled true\n"),
        "{calls}"
    );
    assert!(!calls.contains("-p default config set"), "{calls}");
    assert!(!calls.contains("123:main"), "{calls}");
}

/// `runtime configure --channel app`, with `--allow-user` and
/// `--token-env` given as `answers` and `token`.
fn configure_app(
    lab: &Lab,
    answers: &[crate::model::channel::ChannelUser],
    token: Option<&str>,
    confirm: Confirm,
) -> crate::error::Result<Planned<crate::engine::Configured>> {
    let request = crate::engine::ChannelRequest {
        channel: crate::model::channel::Channel::App,
        token: token.map(str::to_owned),
        answers: answers.to_vec(),
    };
    lab.engine
        .configure_agent(&alice(), &lab.name, None, Some(request), &[], confirm)
}

/// The app channel's files enclos staged in `installers/` and left there.
fn staged_app_files(lab: &Lab) -> Vec<String> {
    let dir = lab.engine.layout.sandbox_installers("home");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    entries
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("app-"))
        .collect()
}

/// Grants the built-in agent `MOBILE_APP_TOKEN` in the policy, from a
/// secret stored for it, with `confirm` (`Ask` leaves it pending while a
/// session runs under the old rules).
fn grant_app_token(lab: &Lab, confirm: Confirm) {
    use crate::model::secret::{SecretRef, SecretValue};
    let token: SecretRef = "home/app".parse().unwrap();
    let value = SecretValue::new("0123abcd".into()).unwrap();
    done(
        lab.engine
            .secret_set(&alice(), &token, Some(&value), Confirm::Yes)
            .unwrap(),
    );
    let before = lab.engine.layout.read_policy("home").unwrap();
    let after = format!(
        "{before}\n[secrets.agents.default]\nenv = {{ MOBILE_APP_TOKEN = \"secret:home/app\" }}\n"
    );
    lab.engine
        .policy_edit(&alice(), &lab.name, &before, &after, confirm)
        .unwrap();
}

/// The app channel (ADR 0042, proposed): refused, with nothing run or
/// staged, while its token is not the agent's own or when asked for
/// people or a token variable the bridge decides instead; a dry run
/// stages nothing; set up, the plugin is in the agent's home, turned on,
/// told its socket, and nothing staged is left behind.
#[test]
fn the_app_channel_is_set_up_once_the_agent_alone_holds_its_token() {
    use crate::model::channel::ChannelUser;
    use crate::model::secret::{SecretRef, SecretValue};
    use crate::secrets::InMemory;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let store = std::rc::Rc::new(InMemory::default());
    // In /tmp: the socket's path must fit in 103 bytes, which macOS's own
    // temporary folder, deep as it is, leaves no room for.
    let root = super::Root {
        parent: "/tmp".into(),
        leaf: "e".to_owned(),
    };
    let lab = Lab::with_secrets_under(Box::new(std::rc::Rc::clone(&store)), &root);
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    let calls = || std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap_or_default();
    let nothing_ran = |lab: &Lab| {
        assert!(!calls().contains("plugins enable"), "{}", calls());
        assert!(!calls().contains("MOBILE_APP"), "{}", calls());
        assert!(
            staged_app_files(lab).is_empty(),
            "{:?}",
            staged_app_files(lab)
        );
    };

    // People to answer, or another token variable: the bridge decides
    // both, so each is refused rather than ignored.
    let users: Vec<ChannelUser> = vec!["111".parse().unwrap()];
    let err = configure_app(&lab, &users, None, Confirm::Yes).unwrap_err();
    assert!(
        err.to_string().contains("`--allow-user` does not apply"),
        "{err}"
    );
    let err = configure_app(&lab, &[], Some("MY_TOKEN"), Confirm::Yes).unwrap_err();
    assert!(
        err.to_string().contains("`--token-env` does not apply")
            && err.to_string().contains("$MOBILE_APP_TOKEN"),
        "{err}"
    );
    nothing_ran(&lab);

    // No token granted: refused, saying how to make and grant one.
    let err = configure_app(&lab, &[], None, Confirm::Yes).unwrap_err();
    assert!(
        err.to_string()
            .contains("gives agent default no $MOBILE_APP_TOKEN")
            && err
                .to_string()
                .contains("enclos secret set home/default-app")
            && err.to_string().contains("[secrets.agents.default]"),
        "{err}"
    );
    nothing_ran(&lab);

    // Granted to the whole sandbox, every agent would hold it: the
    // policy itself is refused, so one token is one agent's.
    let shared: SecretRef = "home/shared-app".parse().unwrap();
    let value = SecretValue::new("0123abcd".into()).unwrap();
    done(
        lab.engine
            .secret_set(&alice(), &shared, Some(&value), Confirm::Yes)
            .unwrap(),
    );
    let before = lab.engine.layout.read_policy("home").unwrap();
    let sandbox_wide =
        format!("{before}\n[secrets]\nenv = {{ MOBILE_APP_TOKEN = \"secret:home/shared-app\" }}\n");
    let err = lab
        .engine
        .policy_edit(&alice(), &lab.name, &before, &sandbox_wide, Confirm::Yes)
        .unwrap_err();
    assert!(
        matches!(&err, Error::Policy(e) if e.is_refused())
            && err.to_string().contains("secrets.env.MOBILE_APP_TOKEN"),
        "{err}"
    );
    nothing_ran(&lab);

    grant_app_token(&lab, Confirm::Yes);
    // A dry run names the copy and runs nothing, and stages nothing.
    let Planned::DryRun(plan) = configure_app(&lab, &[], None, Confirm::DryRun).unwrap() else {
        panic!("a dry run set the app channel up");
    };
    assert!(
        plan.changes
            .iter()
            .any(|c| c.contains("run `cp '~/.hermes/plugins/enclos/plugin.yaml'")),
        "{plan:?}"
    );
    assert!(
        plan.changes
            .iter()
            .any(|c| c.contains("plugins enable enclos")),
        "{plan:?}"
    );
    nothing_ran(&lab);
    // Nor makes the bridge's key for runtime approvals (ADR 0060): it names it.
    assert!(!lab.engine.app_approval_key_path().exists());

    let Planned::Done(configured) = configure_app(&lab, &[], None, Confirm::Yes).unwrap() else {
        panic!("not a dry run");
    };
    let socket = lab.engine.layout.agent_app_socket("home", "default");
    assert_eq!(
        configured.channel,
        Some(crate::engine::ChannelSet::App {
            token: "MOBILE_APP_TOKEN".to_owned(),
            socket: socket.clone(),
        })
    );
    assert_eq!(
        configured.settings,
        [
            "MOBILE_APP_SOCKET",
            "MOBILE_APP_ALLOW_ALL",
            "MOBILE_APP_HOME_CHANNEL",
            "agent.clarify_timeout",
            "MOBILE_APP_BRIDGE_KEY"
        ]
    );
    // The public key of the bridge's key for runtime approvals, made now.
    let public = crate::bridge::keys::approval_key(&lab.engine.app_approval_key_path())
        .unwrap()
        .public_text();
    assert_eq!(
        std::fs::read_to_string(lab.home.join(".hermes/plugins/enclos/plugin.yaml")).unwrap(),
        include_str!("../../../channels/hermes/enclos/plugin.yaml")
    );
    assert!(
        calls().ends_with(&format!(
            "-p default plugins enable enclos\n-p default config set MOBILE_APP_SOCKET {}\n-p default config set MOBILE_APP_ALLOW_ALL true\n-p default config set MOBILE_APP_HOME_CHANNEL home.home.default\n-p default config set agent.clarify_timeout 3600\n-p default config set MOBILE_APP_BRIDGE_KEY {public}\n",
            socket.display()
        )),
        "{}",
        calls()
    );
    assert!(!calls().contains("0123abcd"), "{}", calls());
    assert!(
        staged_app_files(&lab).is_empty(),
        "{:?}",
        staged_app_files(&lab)
    );
}

/// An agent forgotten in the app and set up again gets a Home id never
/// used (ADR 0067, proposed): `runtime configure` claims it in the
/// bridge's database and gives it to the runtime; a dry run claims none.
#[test]
fn an_agent_forgotten_in_the_app_is_set_up_with_a_new_home() {
    use crate::secrets::InMemory;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let store = std::rc::Rc::new(InMemory::default());
    let root = super::Root {
        parent: "/tmp".into(),
        leaf: "f".to_owned(),
    };
    let lab = Lab::with_secrets_under(Box::new(std::rc::Rc::clone(&store)), &root);
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    grant_app_token(&lab, Confirm::Yes);
    let bridge = crate::bridge::store::Store::open(&lab.engine.app_store_path()).unwrap();
    bridge.claim_host("alice").unwrap();
    bridge.ensure_home("home/default", "alice", true).unwrap();
    let (forgotten, _) = bridge
        .forget_agent("home/default", "alice", "phone")
        .unwrap();
    assert_eq!(forgotten, ["home.home.default"]);
    let calls = || std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap_or_default();
    let Planned::DryRun(_) = configure_app(&lab, &[], None, Confirm::DryRun).unwrap() else {
        panic!("a dry run set the app channel up");
    };
    assert_eq!(bridge.home_of("home/default").unwrap(), None);
    let Planned::Done(_) = configure_app(&lab, &[], None, Confirm::Yes).unwrap() else {
        panic!("not a dry run");
    };
    assert!(
        calls().contains("-p default config set MOBILE_APP_HOME_CHANNEL home.home.default.2\n"),
        "{}",
        calls()
    );
    assert_eq!(
        bridge.home_of("home/default").unwrap().as_deref(),
        Some("home.home.default.2")
    );
}

/// The app channel's token granted only by the pending policy waits for
/// it: nothing runs, and nothing is staged, before `policy apply`.
#[test]
fn an_app_channel_whose_token_is_only_pending_is_refused() {
    use crate::secrets::InMemory;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let store = std::rc::Rc::new(InMemory::default());
    let lab = Lab::with_secrets(Box::new(std::rc::Rc::clone(&store)));
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    // A session under rules the grant changes keeps it pending.
    let sleeping = super::sandbox::Sleeping::new();
    let mut session = super::sandbox::session_of(&lab.engine, &lab.name, sleeping.process());
    session.compiled = Some("/compiled/at-launch.sb".into());
    super::sandbox::put(&lab.engine, &session);
    grant_app_token(&lab, Confirm::Ask);
    let err = configure_app(&lab, &[], None, Confirm::Yes).unwrap_err();
    assert!(
        err.to_string()
            .contains("pending policy of sandbox home gives agent default $MOBILE_APP_TOKEN")
            && err.to_string().contains("enclos policy apply home"),
        "{err}"
    );
    let calls = std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap_or_default();
    assert!(!calls.contains("plugins enable"), "{calls}");
    assert!(staged_app_files(&lab).is_empty());
    drop(sleeping);
}

/// A socket path longer than a Unix socket's may be is refused before
/// anything runs or is staged, saying to move ENCLOS_HOME.
#[test]
fn an_app_channel_whose_socket_path_is_too_long_is_refused() {
    use crate::secrets::InMemory;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let store = std::rc::Rc::new(InMemory::default());
    let root = super::Root {
        leaf: "e".repeat(80),
        ..super::Root::usual()
    };
    let lab = Lab::with_secrets_under(Box::new(std::rc::Rc::clone(&store)), &root);
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    grant_app_token(&lab, Confirm::Yes);
    let socket = lab.engine.layout.agent_app_socket("home", "default");
    assert!(socket.as_os_str().len() > 103, "{}", socket.display());
    let err = configure_app(&lab, &[], None, Confirm::Yes).unwrap_err();
    assert!(
        err.to_string()
            .contains("longer than a Unix socket's path may be")
            && err.to_string().contains("ENCLOS_HOME"),
        "{err}"
    );
    let calls = std::fs::read_to_string(lab.home.join("hermes-calls")).unwrap_or_default();
    assert!(!calls.contains("plugins enable"), "{calls}");
    assert!(staged_app_files(&lab).is_empty());
}

/// A session is given the port its gateway listens on, and says why when
/// it is given none; the gateway's own launch is given none (ADR 0028).
#[test]
fn a_session_is_given_its_gateways_port_and_the_gateway_none() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(RECORDS_SERVICE_PORT, Confirm::Yes).unwrap()).installed);
    let ended = std::sync::atomic::AtomicBool::new(false);
    let end = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    assert_eq!(end.exit, 0, "{end:?}");
    let seen = std::fs::read_to_string(lab.home.join("gateway-port")).unwrap();
    assert_eq!(seen, "none");

    let records = vec![
        "/bin/sh".into(),
        "-c".into(),
        "printf '%s' \"$ENCLOS_FAKE_SERVICE_PORT\" > \"$HOME/session-port\"".into(),
    ];
    let session_port = || std::fs::read_to_string(lab.home.join("session-port")).unwrap();
    // No gateway running: none, and why.
    let end = done(
        lab.engine
            .connect(&alice(), &lab.name, records.clone(), Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(session_port(), "none");
    assert!(
        end.notes
            .iter()
            .any(|n| n.contains("cannot reach the gateway (the gateway is not running)")),
        "{:?}",
        end.notes
    );
    // A gateway listening: its port, and nothing to say.
    let (gateway, port) = super::listener::gateway(&lab.engine, &lab.name, 1);
    let end = lab
        .engine
        .connect(&alice(), &lab.name, records, Confirm::Yes);
    super::listener::end(gateway);
    let end = done(end.unwrap());
    assert_eq!(session_port(), port.to_string());
    assert!(
        !end.notes.iter().any(|n| n.contains("cannot reach")),
        "{:?}",
        end.notes
    );
}

#[test]
fn a_launch_ends_a_service_session_whose_launch_was_killed() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(LEAVES, Confirm::Yes).unwrap()).installed);
    // As the service manager's timeout leaves it: a session open, its
    // process gone.
    let dead = spawn_unmarked(&mut std::process::Command::new("/usr/bin/true")).unwrap();
    let root = crate::lifecycle::process::reference_of_child(&dead).unwrap();
    let mut dead = dead;
    dead.wait().unwrap();
    record_service_session(&lab, "gateway", root, None);
    assert_eq!(open_service_sessions(&lab).len(), 1);
    let ended = std::sync::atomic::AtomicBool::new(false);
    lab.engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    assert!(open_service_sessions(&lab).is_empty());
}

/// Records an open session of the runtime service `service` whose
/// program is `root`, as a `launch` would have.
fn record_service_session(
    lab: &Lab,
    service: &str,
    root: crate::model::session::ProcessRef,
    pgid: Option<u32>,
) -> crate::model::session::SessionId {
    lab.engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let (version, snapshot) = lab.engine.state.active_policy(&lab.name)?.unwrap();
                let session = crate::model::session::SessionRecord {
                    id: crate::model::session::SessionId(0),
                    sandbox: lab.name.clone(),
                    kind: crate::model::session::SessionKind::Service,
                    service: Some(service.to_owned()),
                    version: version.version,
                    snapshot: snapshot.id,
                    compiled: None,
                    pgid,
                    root,
                    cgroup: None,
                    tracked: Vec::new(),
                    started_at: crate::model::now(),
                    ended_at: None,
                };
                Ok(lab.engine.state.put_session(lock, &session)?)
            },
        )
        .unwrap()
}

/// A `sleep` this test starts in a process group of its own, standing in
/// for the runtime of a service whose `launch` was killed: still running,
/// with nothing waiting for it but this test.
fn orphan_runtime() -> (std::process::Child, crate::model::session::ProcessRef) {
    use std::os::unix::process::CommandExt;
    let child = spawn_unmarked(
        std::process::Command::new("/bin/sleep")
            .arg("600")
            .process_group(0),
    )
    .unwrap();
    let root = crate::lifecycle::process::reference_of_child(&child).unwrap();
    (child, root)
}

/// Waits for the stub gateway to write its pids, runs `then`, then sets
/// `ended`.
fn end_once_started(
    pids_file: PathBuf,
    ended: std::sync::Arc<std::sync::atomic::AtomicBool>,
    then: impl FnOnce() + Send + 'static,
) -> std::thread::JoinHandle<Vec<u32>> {
    use std::time::{Duration, Instant};
    std::thread::spawn(move || {
        let start = Instant::now();
        while !pids_file.exists() {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "the stub gateway did not start"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        let pids = pids_in(&pids_file);
        then();
        ended.store(true, std::sync::atomic::Ordering::Relaxed);
        pids
    })
}

#[test]
fn a_launch_stops_a_live_session_of_its_service_before_starting_another() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(GATEWAY, Confirm::Yes).unwrap()).installed);
    // The gateway a killed `launch` left running, and another service's
    // runtime, which this launch has no reason to touch.
    let (mut prior, prior_root) = orphan_runtime();
    let prior_id = record_service_session(&lab, "gateway", prior_root, Some(prior.id()));
    let (mut other, other_root) = orphan_runtime();
    let other_id = record_service_session(&lab, "mail", other_root, Some(other.id()));

    let ended = Arc::new(AtomicBool::new(false));
    // Whether the prior gateway still ran once the new one started; a
    // zombie, not yet reaped by this test, does not count.
    let prior_pid = prior.id();
    let prior_ran = std::sync::Arc::new(AtomicBool::new(true));
    let teller = {
        let prior_ran = Arc::clone(&prior_ran);
        end_once_started(
            lab.home.join("gateway-pids"),
            Arc::clone(&ended),
            move || {
                let running = crate::lifecycle::process::reference(prior_pid).unwrap();
                prior_ran.store(running.is_some(), std::sync::atomic::Ordering::Relaxed);
            },
        )
    };
    let end = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    let started = teller.join().unwrap();

    assert!(
        !prior_ran.load(std::sync::atomic::Ordering::Relaxed),
        "the prior gateway still ran when the new one started"
    );
    prior.wait().unwrap();
    assert_eq!(end.left, Left::Nothing, "{end:?}");
    assert_gone(&started);
    // The other service's session is untouched.
    assert!(
        other.try_wait().unwrap().is_none(),
        "the other service's runtime was ended"
    );
    let open = open_service_sessions(&lab);
    assert_eq!(
        open.iter().map(|s| s.id).collect::<Vec<_>>(),
        [other_id],
        "{open:?}"
    );
    // The launch's audit entry says what it stopped.
    let audit = lab.audit();
    assert!(
        audit.contains(&format!(
            "after stopping and ending gateway service session {prior_id}, left by an earlier launch"
        )),
        "{audit}"
    );
    other.kill().unwrap();
    other.wait().unwrap();
}

/// Runs the gateway once, after `change` did what it does to the sandbox's
/// `tmp`, and says whether that is then a folder.
fn tmp_is_a_folder_after_a_launch(change: impl FnOnce(&Path)) -> bool {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(GATEWAY, Confirm::Yes).unwrap()).installed);
    let tmp = lab
        .engine
        .layout
        .sandbox_home(lab.name.as_str())
        .join("tmp");
    change(&tmp);
    let ended = Arc::new(AtomicBool::new(false));
    let teller = end_once_started(lab.home.join("gateway-pids"), Arc::clone(&ended), || {});
    lab.engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    teller.join().unwrap();
    tmp.symlink_metadata().is_ok_and(|found| found.is_dir())
}

/// A sandbox may remove the folder `TMPDIR` names: a service gets it back as
/// it starts, as every other session does.
#[test]
fn a_service_gets_back_the_tmp_folder_its_sandbox_removed() {
    assert!(tmp_is_a_folder_after_a_launch(|tmp| {
        std::fs::remove_dir_all(tmp).unwrap();
    }));
}

/// What a sandbox leaves in its place cannot keep a service from starting,
/// or the service manager would start it again and again.
#[test]
fn a_file_a_sandbox_left_in_place_of_tmp_keeps_no_service_from_starting() {
    assert!(tmp_is_a_folder_after_a_launch(|tmp| {
        std::fs::remove_dir_all(tmp).unwrap();
        std::fs::write(tmp, "a file").unwrap();
    }));
}

/// A session starts in the group it records, for every kind of start: the
/// process tree alone would not show a mistake here, as `stop` would still
/// find the program.
#[test]
fn a_session_starts_in_the_group_it_records_as_what_it_was_started_for() {
    use crate::engine::start::{CommandKind, Group, Starting};
    use crate::lifecycle::process::group_of;
    use crate::model::session::SessionKind;

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(GATEWAY, Confirm::Yes).unwrap()).installed);
    let me = std::process::id();
    let mine = group_of(me).unwrap();
    let command = |group| Starting::Command {
        kind: CommandKind::Interactive,
        group,
        reads: &[],
    };
    let sleep = ["/bin/sleep".into(), "30".into()];
    for (starting, kind, service, ours, recorded_ours) in [
        (
            command(Group::Own),
            SessionKind::Interactive,
            None,
            false,
            false,
        ),
        (
            command(Group::ThisProcess),
            SessionKind::Interactive,
            None,
            true,
            true,
        ),
        (
            command(Group::Caller),
            SessionKind::Interactive,
            None,
            true,
            false,
        ),
        (
            Starting::Service { service: "gateway" },
            SessionKind::Service,
            Some("gateway".to_owned()),
            false,
            false,
        ),
    ] {
        let lock = lab.engine.state.lock().unwrap();
        let started = lab
            .engine
            .start_session(&lock, &lab.name, &sleep, starting, || Ok(()));
        drop(lock);
        let Ok(mut started) = started else {
            panic!("{starting:?} did not start");
        };
        let child = started.child.id();
        let group = group_of(child).unwrap();
        started.child.kill().unwrap();
        started.child.wait().unwrap();
        assert_eq!(group, if ours { mine } else { Some(child) }, "{starting:?}");
        let pgid = started.session.pgid;
        match (recorded_ours, ours) {
            (true, _) => assert_eq!(pgid, Some(me), "{starting:?}"),
            (false, true) => assert_eq!(pgid, None, "{starting:?}"),
            (false, false) => assert_eq!(pgid, Some(child), "{starting:?}"),
        }
        assert_eq!(started.session.kind, kind, "{starting:?}");
        assert_eq!(started.session.service, service, "{starting:?}");
    }
}

/// `sh` writes its pid, then becomes a long sleep: what a start that fails
/// must end.
fn writes_its_pid_and_sleeps(pid_file: &Path) -> Vec<std::ffi::OsString> {
    vec![
        "/bin/sh".into(),
        "-c".into(),
        "echo $$ > \"$0.new\"; mv \"$0.new\" \"$0\"; exec /bin/sleep 30".into(),
        pid_file.into(),
    ]
}

fn wait_for_pid(pid_file: &Path) -> u32 {
    use std::time::{Duration, Instant};
    let begun = Instant::now();
    while !pid_file.exists() {
        assert!(
            begun.elapsed() < Duration::from_secs(10),
            "it did not start"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    pids_in(pid_file)[0]
}

/// A start that fails once the program runs and before its marker is named,
/// for either kind of session, ends the program, and leaves no session open
/// and no marker behind.
#[test]
fn a_start_that_fails_before_it_is_recorded_ends_its_program() {
    use crate::engine::start::{CommandKind, Group, Starting};
    use crate::model::session::SessionKind;
    use std::cell::Cell;

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(GATEWAY, Confirm::Yes).unwrap()).installed);
    let pid_file = lab.home.join("program-pid");
    let command = writes_its_pid_and_sleeps(&pid_file);
    for starting in [
        Starting::Command {
            kind: CommandKind::Interactive,
            group: Group::Own,
            reads: &[],
        },
        Starting::Service { service: "gateway" },
    ] {
        let _ = std::fs::remove_file(&pid_file);
        let pid = Cell::new(0);
        let lock = lab.engine.state.lock().unwrap();
        let started = lab
            .engine
            .start_session(&lock, &lab.name, &command, starting, || {
                pid.set(wait_for_pid(&pid_file));
                Err::<(), _>(Error::Session {
                    what: "refused before it was recorded".into(),
                })
            });
        drop(lock);
        let Err(error) = started else {
            panic!("a start that failed was recorded");
        };
        assert!(error.to_string().contains("refused before"), "{error}");
        assert_eq!(
            crate::lifecycle::process::reference(pid.get()).unwrap(),
            None
        );
        let open = lab.engine.state.sessions(&lab.name, true).unwrap();
        assert!(
            open.iter().all(|s| s.kind == SessionKind::Proxy),
            "{open:?}"
        );
        let left: Vec<_> = std::fs::read_dir(lab.engine.markers(&lab.name))
            .map_or_else(|_| Vec::new(), |files| files.flatten().collect());
        assert!(left.is_empty(), "{left:?}");
    }
}

/// The state's write is the failure a start can really meet: by then the
/// marker is named, and the program is ended all the same.
#[test]
fn a_session_that_cannot_be_written_ends_its_program() {
    use crate::engine::start::Starting;
    use crate::model::session::SessionKind;
    use std::cell::Cell;

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(GATEWAY, Confirm::Yes).unwrap()).installed);
    let pid_file = lab.home.join("program-pid");
    let command = writes_its_pid_and_sleeps(&pid_file);
    let conn = rusqlite::Connection::open(lab.engine.layout.state_db()).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER no_session BEFORE INSERT ON sessions
             BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
    )
    .unwrap();
    let pid = Cell::new(0);
    let lock = lab.engine.state.lock().unwrap();
    let started = lab.engine.start_session(
        &lock,
        &lab.name,
        &command,
        Starting::Service { service: "gateway" },
        || {
            pid.set(wait_for_pid(&pid_file));
            Ok(())
        },
    );
    drop(lock);
    conn.execute_batch("DROP TRIGGER no_session").unwrap();
    let Err(error) = started else {
        panic!("a session that was not written started");
    };
    assert!(error.to_string().contains("injected failure"), "{error}");
    assert_eq!(
        crate::lifecycle::process::reference(pid.get()).unwrap(),
        None
    );
    let open = lab.engine.state.sessions(&lab.name, true).unwrap();
    assert!(
        open.iter().all(|s| s.kind == SessionKind::Proxy),
        "{open:?}"
    );
}

/// A program that cannot start is named, for either kind of session, and
/// leaves no marker.
#[test]
fn a_program_that_cannot_start_is_named_and_leaves_no_marker() {
    use crate::engine::start::{CommandKind, Group, Starting};

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(GATEWAY, Confirm::Yes).unwrap()).installed);
    let command = ["/nonexistent/program".into()];
    for (starting, says) in [
        (
            Starting::Command {
                kind: CommandKind::Interactive,
                group: Group::Own,
                reads: &[],
            },
            format!("could not start /nonexistent/program in {}:", lab.name),
        ),
        (
            Starting::Service { service: "gateway" },
            format!(
                "could not start the {} gateway service:",
                RuntimeKind::Hermes
            ),
        ),
    ] {
        let lock = lab.engine.state.lock().unwrap();
        let started = lab
            .engine
            .start_session(&lock, &lab.name, &command, starting, || Ok(()));
        drop(lock);
        let Err(error) = started else {
            panic!("a program that does not exist started");
        };
        assert!(error.to_string().starts_with(&says), "{error}");
        let left: Vec<_> = std::fs::read_dir(lab.engine.markers(&lab.name))
            .map_or_else(|_| Vec::new(), |files| files.flatten().collect());
        assert!(left.is_empty(), "{left:?}");
    }
}

/// A `launch` ends what another service's killed `launch` left recorded,
/// which `stop_sessions`, asked only about its own service, would not reach.
#[test]
fn a_launch_ends_a_dead_session_of_another_service() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    assert!(done(lab.install(GATEWAY, Confirm::Yes).unwrap()).installed);
    let dead = record_service_session(&lab, "mail", super::sandbox::gone_process(), None);
    let ended = Arc::new(AtomicBool::new(false));
    let teller = end_once_started(lab.home.join("gateway-pids"), Arc::clone(&ended), || {});
    lab.engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap();
    teller.join().unwrap();
    let open = open_service_sessions(&lab);
    assert!(open.iter().all(|s| s.id != dead), "{open:?}");
}

#[test]
fn a_runtime_that_outlives_being_told_to_end_is_audited_and_its_session_stays_open() {
    use crate::lifecycle::stop::{Stopped, Survivor, Why};
    use crate::model::audit::AuditResult;
    use crate::model::session::Member;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    // Nothing survives KILL on demand: this stop sends no signal and
    // reports the program as having survived both.
    let lab = Lab::stopping_with(|_, session, _| {
        Ok(Stopped::Survivors(vec![Survivor {
            member: Member {
                pid: session.root.pid,
                started: session.root.started.clone(),
                command: "hermes".into(),
            },
            why: Why::Survived,
        }]))
    });
    assert!(done(lab.install(GATEWAY, Confirm::Yes).unwrap()).installed);
    let ended = Arc::new(AtomicBool::new(false));
    let teller = end_once_started(lab.home.join("gateway-pids"), Arc::clone(&ended), || {});
    let err = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap_err();
    let started = teller.join().unwrap();
    assert!(err.to_string().contains("survived TERM and KILL"), "{err}");

    // The end is audited as failed, naming what still runs.
    let entries = lab.engine.audit(None).unwrap();
    let last = entries.last().unwrap();
    assert_eq!(last.intent.command, "service end");
    let outcome = &last.finished.as_ref().expect("finished").outcome;
    assert_eq!(outcome.result, AuditResult::Failed, "{outcome:?}");
    let open = open_service_sessions(&lab);
    assert_eq!(open.len(), 1, "{open:?}");
    let message = &outcome.message;
    assert!(
        message.contains(&format!("pid {} hermes", open[0].root.pid)),
        "{message}"
    );
    assert!(
        message.contains(&format!("session {} stays open", open[0].id)),
        "{message}"
    );
    assert_eq!(err.to_string(), *message);
    // The session stays open while its program runs; `sandbox stop`,
    // with the real stop, ends it.
    drop(lab);
    assert_gone(&started);
}

#[test]
fn a_runtime_enclos_cannot_stop_is_audited_and_its_session_stays_open() {
    use crate::lifecycle::process::PsError;
    use crate::model::audit::AuditResult;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    // `ps` failing whenever the members are stopped: nothing is signalled.
    let lab = Lab::stopping_with(|_, _, _| Err(PsError::new("ps failed")));
    assert!(done(lab.install(GATEWAY, Confirm::Yes).unwrap()).installed);
    let ended = Arc::new(AtomicBool::new(false));
    let teller = end_once_started(lab.home.join("gateway-pids"), Arc::clone(&ended), || {});
    let err = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap_err();
    let started = teller.join().unwrap();
    assert!(
        err.to_string()
            .contains("could not stop the members of session"),
        "{err}"
    );

    // `launch` returns instead of trying again forever, and the end is
    // audited as failed.
    let entries = lab.engine.audit(None).unwrap();
    let last = entries.last().unwrap();
    assert_eq!(last.intent.command, "service end");
    let outcome = &last.finished.as_ref().expect("finished").outcome;
    assert_eq!(outcome.result, AuditResult::Failed, "{outcome:?}");
    assert!(outcome.message.contains("ps failed"), "{outcome:?}");
    let open = open_service_sessions(&lab);
    assert_eq!(open.len(), 1, "{open:?}");
    drop(lab);
    assert_gone(&started);
}

#[test]
fn a_launch_refuses_to_start_beside_an_earlier_session_that_does_not_stop() {
    use crate::lifecycle::stop::{Stopped, Survivor, Why};
    use crate::model::audit::AuditResult;
    use crate::model::session::Member;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    // The pid of the one runtime this stop reports as surviving KILL,
    // without signalling it; every other session it stops for real.
    static STUBBORN: AtomicU32 = AtomicU32::new(0);
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::stopping_with(|cgroups, session, grace| {
        if session.root.pid != STUBBORN.load(Ordering::Relaxed) {
            return crate::lifecycle::stop::stop(cgroups, session, grace);
        }
        Ok(Stopped::Survivors(vec![Survivor {
            member: Member {
                pid: session.root.pid,
                started: session.root.started.clone(),
                command: "hermes".into(),
            },
            why: Why::Survived,
        }]))
    });
    assert!(done(lab.install(GATEWAY, Confirm::Yes).unwrap()).installed);
    // Two gateways that killed launches left: the first stops, the
    // second does not.
    let (mut first, first_root) = orphan_runtime();
    let first_id = record_service_session(&lab, "gateway", first_root, Some(first.id()));
    let (mut stubborn, stubborn_root) = orphan_runtime();
    STUBBORN.store(stubborn.id(), Ordering::Relaxed);
    let stubborn_id = record_service_session(&lab, "gateway", stubborn_root, Some(stubborn.id()));

    let ended = AtomicBool::new(false);
    let err = lab
        .engine
        .launch_until(&alice(), &lab.name, "gateway", &ended)
        .unwrap_err()
        .to_string();
    // It names the process to end, and the session it already ended.
    assert!(
        err.contains(&format!(
            "the gateway service session {stubborn_id} of sandbox {} did not stop (pid {} hermes: still runs after TERM and KILL)",
            lab.name,
            stubborn.id()
        )),
        "{err}"
    );
    assert!(err.contains("a second gateway was not started"), "{err}");
    assert!(err.contains("End what still runs"), "{err}");
    assert!(
        err.contains(&format!(
            "after stopping and ending gateway service session {first_id}, left by an earlier launch"
        )),
        "{err}"
    );

    // No gateway started; the first is stopped and its session ended;
    // the stubborn one's session stays open.
    assert!(!lab.home.join("gateway-pids").exists());
    assert!(
        first.try_wait().unwrap().is_some(),
        "the first gateway runs"
    );
    let open = open_service_sessions(&lab);
    assert_eq!(
        open.iter().map(|s| s.id).collect::<Vec<_>>(),
        [stubborn_id],
        "{open:?}"
    );
    // The failed launch entry says all of it.
    let entries = lab.engine.audit(None).unwrap();
    let last = entries.last().unwrap();
    assert_eq!(last.intent.command, "launch");
    let outcome = &last.finished.as_ref().expect("finished").outcome;
    assert_eq!(outcome.result, AuditResult::Failed, "{outcome:?}");
    assert_eq!(outcome.message, err);
    // `sandbox stop`, with the real stop, ends the stubborn runtime.
    drop(lab);
    stubborn.wait().unwrap();
}

#[test]
fn a_start_ends_the_proxy_a_connect_started_and_leaves_other_sessions() {
    use crate::model::session::SessionKind;
    use crate::service::fake::FakeServices;

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = std::rc::Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(std::rc::Rc::clone(&fake))));
    // The install starts a proxy as `connect` would, and records it.
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    let sessions = lab.engine.state.sessions(&lab.name, true).unwrap();
    let proxy = sessions
        .iter()
        .find(|s| s.kind == SessionKind::Proxy)
        .expect("the install recorded a proxy")
        .clone();
    // Another session, which `start` has no reason to end.
    let mut other = spawn_unmarked(std::process::Command::new("/bin/sleep").arg("60")).unwrap();
    let root = crate::lifecycle::process::reference_of_child(&other).unwrap();
    lab.engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let (version, snapshot) = lab.engine.state.active_policy(&lab.name)?.unwrap();
                let session = crate::model::session::SessionRecord {
                    id: crate::model::session::SessionId(0),
                    sandbox: lab.name.clone(),
                    kind: SessionKind::Interactive,
                    service: None,
                    version: version.version,
                    snapshot: snapshot.id,
                    compiled: None,
                    pgid: None,
                    root,
                    cgroup: None,
                    tracked: Vec::new(),
                    started_at: crate::model::now(),
                    ended_at: None,
                };
                lab.engine.state.put_session(lock, &session)?;
                Ok(())
            },
        )
        .unwrap();

    lab.engine.start_sandbox(&alice(), &lab.name).unwrap();
    assert_eq!(fake.started.borrow().len(), 2);
    assert_gone(&[proxy.root.pid]);
    let open = lab.engine.state.sessions(&lab.name, true).unwrap();
    assert!(
        open.iter().all(|s| s.kind != SessionKind::Proxy),
        "{open:?}"
    );
    assert_eq!(
        open.iter()
            .filter(|s| s.kind == SessionKind::Interactive)
            .count(),
        1
    );
    assert!(
        other.try_wait().unwrap().is_none(),
        "the other session's program was ended"
    );
    other.kill().unwrap();
    other.wait().unwrap();
}

fn portable_installer() -> String {
    INSTALLS.replace("exit 0\nSTUB", "if [ \"$1 $2\" = \"profile export\" ]; then cat \"$HOME/runtime-export-source\" > \"$5\"; fi\nexit 0\nSTUB")
}

fn portable_photo() -> Vec<u8> {
    let mut out = std::io::Cursor::new(Vec::new());
    image::RgbImage::new(2, 2)
        .write_to(&mut out, image::ImageFormat::Png)
        .unwrap();
    out.into_inner()
}

#[test]
fn portable_export_materializes_file_credentials_while_stopped_and_cleans_them_on_failure() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::with_secrets(Box::new(crate::secrets::InMemory::default()));
    done(lab.install(&portable_installer(), Confirm::Yes).unwrap());
    let agent: AgentName = "source".parse().unwrap();
    std::fs::create_dir_all(lab.home.join(".hermes/profiles/source")).unwrap();
    std::fs::write(
        lab.home.join(".hermes/profiles/source/config.yaml"),
        "model: source",
    )
    .unwrap();
    lab.engine
        .secret_set(
            &alice(),
            &"home/source-api".parse().unwrap(),
            Some(&crate::model::secret::SecretValue::new("private-fixture".into()).unwrap()),
            Confirm::Yes,
        )
        .unwrap();
    let before = lab.engine.layout.read_policy("home").unwrap();
    let after = format!(
        "{before}\n[secrets.agents.source]\nenv = {{ API_KEY = \"secret:home/source-api\" }}\n"
    );
    lab.engine
        .policy_edit(&alice(), &lab.name, &before, &after, Confirm::Yes)
        .unwrap();
    let python = lab.home.join(".hermes/hermes-agent/.hermes/bin/python");
    std::fs::create_dir_all(python.parent().unwrap()).unwrap();
    let wrapper = r#"python3 - "$6" <<'PY'
import json, os, pathlib, sys
home = pathlib.Path(os.environ['HOME'])
source = home.parent / 'secrets/source.env'
files = json.loads(sys.argv[1])['credential_files']
staged = pathlib.Path(files[str(source)])
assert staged.is_file() and 'API_KEY' in staged.read_text()
(home / 'export-credentials-observed').write_text(str(staged))
PY
if [ -f "$HOME/retain-service-delivery" ]; then
  mkdir -p "$HOME/../secrets"
  printf 'live-service-delivery' > "$HOME/../secrets/source.env"
fi
if [ -f "$HOME/fail-export" ]; then exit 92; fi
exec python3 "$@"
"#;
    crate::test_scripts::write_script(&python, wrapper);
    let secrets = lab.engine.layout.sandbox_secrets_dir("home");
    assert!(!secrets.exists());
    let archive = lab._dir.path().join("file-credentials.enclos");
    done(
        lab.engine
            .export_agent(&alice(), &lab.name, &agent, &archive, Confirm::Yes)
            .unwrap(),
    );
    assert!(lab.home.join("export-credentials-observed").is_file());
    assert!(
        !secrets.exists(),
        "temporary delivery must not outlive export"
    );
    let staged = std::fs::read_to_string(lab.home.join("export-credentials-observed")).unwrap();
    assert!(!Path::new(&staged).exists());
    std::fs::write(lab.home.join("fail-export"), "").unwrap();
    std::fs::write(lab.home.join("retain-service-delivery"), "").unwrap();
    assert!(
        lab.engine
            .export_agent(
                &alice(),
                &lab.name,
                &agent,
                &lab._dir.path().join("failed-export.enclos"),
                Confirm::Yes
            )
            .is_err()
    );
    let staged = std::fs::read_to_string(lab.home.join("export-credentials-observed")).unwrap();
    assert!(
        !Path::new(&staged).exists(),
        "failed export must clean its own delivery"
    );
    assert_eq!(
        std::fs::read_to_string(secrets.join("source.env")).unwrap(),
        "live-service-delivery"
    );
}

#[test]
fn portable_agent_moves_between_sandboxes_on_one_host_with_name_and_image() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let root = super::Root {
        parent: PathBuf::from("/tmp"),
        leaf: "e".into(),
    };
    let lab = Lab::with_secrets_under(Box::new(crate::secrets::InMemory::default()), &root);
    let installer = portable_installer();
    done(lab.install(&installer, Confirm::Yes).unwrap());
    let source_agent: AgentName = "source".parse().unwrap();
    let profile = lab.home.join(".hermes/profiles/source");
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::write(profile.join("config.yaml"), "model: source").unwrap();
    let bytes = b"runtime data is opaque, including ../../pretend/path";
    std::fs::write(profile.join("memory.md"), bytes).unwrap();
    let photo = portable_photo();
    let store = crate::bridge::store::Store::open(&lab.engine.app_store_path()).unwrap();
    store
        .import_presentation("home/source", Some("Gégé Commit"), Some(&photo))
        .unwrap();
    store.set_host("owner").unwrap();
    store.ensure_home("home/source", "owner", true).unwrap();
    let source_home = crate::bridge::store::home_id("home/source");
    store
        .add(
            "original-message",
            &source_home,
            &crate::bridge::store::From::Agent,
            "history survives",
            "reply",
        )
        .unwrap();
    let secret = "home/source-api".parse().unwrap();
    lab.engine
        .secret_set(
            &alice(),
            &secret,
            Some(
                &crate::model::secret::SecretValue::new("credential-survives-privately".into())
                    .unwrap(),
            ),
            Confirm::Yes,
        )
        .unwrap();
    lab.engine
        .secret_set(
            &alice(),
            &"home/source-app".parse().unwrap(),
            Some(&crate::model::secret::SecretValue::new("old-bridge-token".into()).unwrap()),
            Confirm::Yes,
        )
        .unwrap();
    let before = lab.engine.layout.read_policy("home").unwrap();
    let after = format!(
        "{before}\n[secrets.agents.source]\nenv = {{ API_TOKEN = \"secret:home/source-api\", MOBILE_APP_TOKEN = \"secret:home/source-app\" }}\n"
    );
    lab.engine
        .policy_edit(&alice(), &lab.name, &before, &after, Confirm::Yes)
        .unwrap();
    let archive = lab._dir.path().join("gege.enclos");
    let exported = done(
        lab.engine
            .export_agent(&alice(), &lab.name, &source_agent, &archive, Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(exported.path, archive.canonicalize().unwrap());
    assert_eq!(
        store
            .agent_name("home/source")
            .unwrap()
            .display_name
            .as_deref(),
        Some("Gégé Commit")
    );
    assert!(profile.is_dir(), "export must leave the source in place");

    let other: SandboxName = "other".parse().unwrap();
    done(
        lab.engine
            .create_sandbox(
                &alice(),
                SandboxSpec {
                    name: other.clone(),
                    backend: BackendKind::Seatbelt,
                    template: "minimal".parse().unwrap(),
                },
                Confirm::Yes,
            )
            .unwrap(),
    );
    struct Stop<'a>(&'a Engine, SandboxName);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            let _ = self.0.stop_sandbox(&alice(), &self.1, Confirm::Yes);
        }
    }
    let _stop = Stop(&lab.engine, other.clone());
    let runtime = TestRuntime::new(lab._dir.path(), &installer);
    done(
        lab.engine
            .install_runtime_with(&alice(), &other, &runtime, Confirm::Yes)
            .unwrap(),
    );
    let before = lab.engine.layout.read_policy(other.as_str()).unwrap();
    lab.engine
        .secret_set(
            &alice(),
            &"other/target-api".parse().unwrap(),
            Some(&crate::model::secret::SecretValue::new("destination-key".into()).unwrap()),
            Confirm::Yes,
        )
        .unwrap();
    let mut conflicting = before.parse::<toml_edit::DocumentMut>().unwrap();
    conflicting["secrets"]["env"]["API_TOKEN"] = toml_edit::value("secret:other/target-api");
    let conflicting = conflicting.to_string();
    lab.engine
        .policy_edit(&alice(), &other, &before, &conflicting, Confirm::Yes)
        .unwrap();
    let error = lab
        .engine
        .import_agent_export(
            &alice(),
            &other,
            "comptoir-dev".parse().unwrap(),
            &archive,
            false,
            Confirm::Yes,
        )
        .unwrap_err();
    assert!(error.to_string().contains("API_TOKEN"));
    assert!(
        !lab.engine
            .sandbox_home(&other)
            .join(".hermes/profiles/comptoir-dev")
            .exists(),
        "a credential policy conflict must refuse before importing runtime data"
    );
    assert_eq!(
        lab.engine.layout.read_policy(other.as_str()).unwrap(),
        conflicting
    );
    lab.engine
        .policy_edit(&alice(), &other, &conflicting, &before, Confirm::Yes)
        .unwrap();
    let policy_before = lab.engine.policy(&other).unwrap().snapshot.policy;
    // An agent of the destination's name was forgotten in the app: the
    // import claims a new Home for it (ADR 0067, proposed).
    let host = store.host_person().unwrap().unwrap();
    store
        .forget_agent("other/comptoir-dev", &host, "phone")
        .unwrap();
    let manifest = done(
        lab.engine
            .import_agent_export(
                &alice(),
                &other,
                "comptoir-dev".parse().unwrap(),
                &archive,
                false,
                Confirm::Yes,
            )
            .unwrap(),
    );
    assert_eq!(manifest.manifest.source_agent, "home/source");
    assert_eq!(
        std::fs::read(
            lab.engine
                .sandbox_home(&other)
                .join(".hermes/profiles/comptoir-dev/memory.md")
        )
        .unwrap(),
        bytes
    );
    assert_eq!(
        store
            .agent_name("other/comptoir-dev")
            .unwrap()
            .display_name
            .as_deref(),
        Some("Gégé Commit")
    );
    assert_eq!(
        store.avatar("other/comptoir-dev").unwrap().image.as_deref(),
        Some(
            crate::bridge::server::normalize_photo(&photo)
                .unwrap()
                .as_slice()
        )
    );
    let policy_after = lab.engine.policy(&other).unwrap().snapshot.policy;
    assert_eq!(policy_after.fs, policy_before.fs);
    assert_eq!(policy_after.net, policy_before.net);
    assert!(policy_after.secrets.is_empty());
    let grants = &policy_after.agent_secrets["comptoir-dev"];
    assert_eq!(
        lab.engine.granted_values(grants).unwrap()[0].1.expose(),
        "credential-survives-privately"
    );
    assert_ne!(grants["API_TOKEN"].0, secret);
    let app = lab.engine.app_endpoint(&other, "comptoir-dev").unwrap();
    assert_ne!(app.token.expose(), "old-bridge-token");
    assert!(app.socket.to_string_lossy().contains("comptoir-dev"));
    let target_home = "home.other.comptoir-dev.2";
    assert_eq!(
        store.home_of("other/comptoir-dev").unwrap().as_deref(),
        Some(target_home)
    );
    assert_eq!(
        store.messages_after(target_home, 0).unwrap()[0].text,
        "history survives"
    );
    assert_eq!(
        store.messages_after(&source_home, 0).unwrap()[0].id,
        "original-message"
    );
    assert_eq!(
        std::fs::metadata(&archive).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!lab.audit().contains("credential-survives-privately"));
    assert!(profile.is_dir());
    assert!(
        !lab.engine.layout.data().join("agent-transfers").exists(),
        "the whole export must not be copied to another temporary file"
    );
    assert!(
        !std::fs::read_dir(lab.engine.layout.sandbox_installers(other.as_str()))
            .unwrap()
            .any(|e| e
                .unwrap()
                .path()
                .extension()
                .is_some_and(|s| s == "runtime"))
    );
    assert_eq!(manifest.archive.sha256, exported.sha256);
    assert!(matches!(
        manifest.added.as_ref().map(|a| &a.how),
        Some(Added::Imported {
            copy_left: None,
            ..
        })
    ));
    assert!(lab.audit().contains("agent export"));
    assert!(lab.audit().contains("agent import presentation"));
    assert!(lab.audit().contains("without another copy"));
}

#[test]
fn portable_metadata_only_and_dry_run_do_not_import_runtime_or_modify_policy() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    let profile = lab.home.join(".hermes/profiles/main");
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::write(profile.join("config.yaml"), "model: existing").unwrap();
    let path = lab._dir.path().join("presentation.enclos");
    let mut file = std::fs::File::create(&path).unwrap();
    crate::agent_export::write(
        &mut std::io::Cursor::new(b"opaque"),
        &mut file,
        RuntimeKind::Hermes,
        "old/comptoir-dev".into(),
        crate::agent_export::Presentation {
            display_name: Some("Gégé Commit".into()),
            photo: None,
        },
    )
    .unwrap();
    let policy = lab.engine.policy(&lab.name).unwrap().version.version;
    let before = lab.engine.audit(None).unwrap().len();
    assert!(matches!(
        lab.engine
            .import_agent_export(
                &alice(),
                &lab.name,
                "main".parse().unwrap(),
                &path,
                true,
                Confirm::DryRun
            )
            .unwrap(),
        Planned::DryRun(_)
    ));
    assert_eq!(lab.engine.audit(None).unwrap().len(), before);
    assert!(!lab.engine.app_store_path().exists());
    done(
        lab.engine
            .import_agent_export(
                &alice(),
                &lab.name,
                "main".parse().unwrap(),
                &path,
                true,
                Confirm::Yes,
            )
            .unwrap(),
    );
    let store = crate::bridge::store::Store::open(&lab.engine.app_store_path()).unwrap();
    assert_eq!(
        store
            .agent_name("home/main")
            .unwrap()
            .display_name
            .as_deref(),
        Some("Gégé Commit")
    );
    assert_eq!(
        std::fs::read_to_string(profile.join("config.yaml")).unwrap(),
        "model: existing"
    );
    assert_eq!(
        lab.engine.policy(&lab.name).unwrap().version.version,
        policy
    );
    assert!(!lab.home.join("hermes-calls").exists());
    let mut bytes = std::fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&path, bytes).unwrap();
    assert!(
        lab.engine
            .import_agent_export(
                &alice(),
                &lab.name,
                "main".parse().unwrap(),
                &path,
                true,
                Confirm::Yes
            )
            .is_err()
    );
    assert_eq!(store.agent_name("home/main").unwrap().revision, 1);
}

fn review_export_file(lab: &Lab) -> PathBuf {
    let path = lab._dir.path().join("review.enclos");
    let mut file = std::fs::File::create(&path).unwrap();
    crate::agent_export::write(
        &mut std::io::Cursor::new(b"runtime export"),
        &mut file,
        RuntimeKind::Hermes,
        "old/main".into(),
        crate::agent_export::Presentation::default(),
    )
    .unwrap();
    path
}
#[test]
fn review_dry_run_refuses_conflicts_and_describes_service_pause_and_resume() {
    use crate::service::fake::FakeServices;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = std::rc::Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(std::rc::Rc::clone(&fake))));
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    let path = review_export_file(&lab);
    for name in ["tracked", "untracked"] {
        let profile = lab.home.join(".hermes/profiles").join(name);
        std::fs::create_dir_all(&profile).unwrap();
        std::fs::write(profile.join("config.yaml"), "model: fixture").unwrap();
    }
    done(
        lab.engine
            .add_agent(&alice(), &lab.name, agent("tracked"), Confirm::Yes)
            .unwrap(),
    );
    let before = lab.engine.audit(None).unwrap().len();
    for name in ["default", "tracked", "untracked", "hermes"] {
        assert!(
            lab.engine
                .import_agent_export(
                    &alice(),
                    &lab.name,
                    agent(name),
                    &path,
                    false,
                    Confirm::DryRun
                )
                .is_err(),
            "{name}"
        );
    }
    let gateway = lab
        .engine
        .label(
            &lab.name,
            Unit::Runtime(crate::runtime::ServiceName::new("gateway")),
        )
        .unwrap();
    fake.seed(gateway.as_str());
    let Planned::DryRun(plan) = lab
        .engine
        .import_agent_export(
            &alice(),
            &lab.name,
            agent("fresh"),
            &path,
            false,
            Confirm::DryRun,
        )
        .unwrap()
    else {
        panic!("not a plan")
    };
    assert!(
        plan.changes.iter().any(|s| s.contains("stop service")),
        "{plan:?}"
    );
    assert!(
        plan.changes.iter().any(|s| s.contains("install service")),
        "{plan:?}"
    );
    assert_eq!(lab.engine.audit(None).unwrap().len(), before);
}
#[test]
fn review_partial_runtime_import_keeps_the_presentation_recovery_hint() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    let path = review_export_file(&lab);
    std::fs::write(lab.home.join("hermes-after-fails"), "").unwrap();
    let error = lab
        .engine
        .import_agent_export(
            &alice(),
            &lab.name,
            agent("fresh"),
            &path,
            false,
            Confirm::Yes,
        )
        .unwrap_err();
    assert!(error.to_string().contains("--metadata-only"), "{error}");
}

#[test]
fn review_portable_import_preserves_a_staged_copy_cleanup_warning_in_its_report() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let installer=INSTALLS.replace("exit 0\nSTUB","if [ \"$1 $2\" = \"profile import\" ]; then chmod 500 \"$HOME/../installers\"; fi\nexit 0\nSTUB");
    done(lab.install(&installer, Confirm::Yes).unwrap());
    let directory = lab.engine.layout.sandbox_installers(lab.name.as_str());
    struct Writable(PathBuf);
    impl Drop for Writable {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        }
    }
    let _restore = Writable(directory.clone());
    let path = review_export_file(&lab);
    let imported = done(
        lab.engine
            .import_agent_export(
                &alice(),
                &lab.name,
                agent("fresh"),
                &path,
                false,
                Confirm::Yes,
            )
            .unwrap(),
    );
    let Added::Imported {
        end,
        copy_left: Some(left),
        ..
    } = &imported.added.unwrap().how
    else {
        panic!("cleanup warning was discarded")
    };
    assert_eq!(end.exit, 0);
    assert!(left.to_string().contains("remove it yourself"));
    assert_eq!(std::fs::read(&left.path).unwrap(), b"runtime export");
}
#[test]
fn review_resume_failure_reports_that_presentation_was_already_restored() {
    use crate::service::fake::FakeServices;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = std::rc::Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(std::rc::Rc::clone(&fake))));
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    let path = lab._dir.path().join("resume.enclos");
    crate::agent_export::write(
        &mut std::io::Cursor::new(b"runtime export"),
        &mut std::fs::File::create(&path).unwrap(),
        RuntimeKind::Hermes,
        "old/main".into(),
        crate::agent_export::Presentation {
            display_name: Some("Recovered name".into()),
            photo: None,
        },
    )
    .unwrap();
    let gateway = lab
        .engine
        .label(
            &lab.name,
            Unit::Runtime(crate::runtime::ServiceName::new("gateway")),
        )
        .unwrap();
    fake.seed(gateway.as_str());
    *fake.refuse.borrow_mut() = Some("gateway".into());
    let error = lab
        .engine
        .import_agent_export(
            &alice(),
            &lab.name,
            agent("fresh"),
            &path,
            false,
            Confirm::Yes,
        )
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("restoring complete data and presentation"),
        "{error}"
    );
    let store = crate::bridge::store::Store::open(&lab.engine.app_store_path()).unwrap();
    assert_eq!(
        store
            .agent_name("home/fresh")
            .unwrap()
            .display_name
            .as_deref(),
        Some("Recovered name")
    );
}

#[test]
fn usage_reads_each_agents_records_inside_the_sandbox_and_removes_its_report() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    // `scout` is listed, and was never used: no `state.db` of its own.
    let scout = lab.home.join(".hermes/profiles/scout");
    std::fs::create_dir_all(&scout).unwrap();
    std::fs::write(scout.join("config.yaml"), "").unwrap();
    // Hermes's table, without `cache_write_tokens`: an older Hermes's.
    let db = rusqlite::Connection::open(lab.home.join(".hermes/state.db")).unwrap();
    db.execute_batch(
        "create table sessions(id text, source text, model text, title text, started_at real,
             last_activity_at real, api_call_count integer, input_tokens integer,
             output_tokens integer, cache_read_tokens integer, cost_status text,
             estimated_cost_usd real);
         insert into sessions values
             ('s1', 'enclos', 'gpt', 'Weather', 4102444800, 4102444800, 26, 83087, 6084,
              762752, 'included', 0.0),
             ('old', 'cli', 'gpt', 'Old', 1, 1, 1, 9, 9, 9, 'included', 0.0);",
    )
    .unwrap();
    drop(db);

    let since = crate::model::Timestamp::from_second(1_000_000).unwrap();
    let view = lab.engine.usage(&alice(), Some(&lab.name), since).unwrap();
    let [sandbox] = view.sandboxes.as_slice() else {
        panic!("{view:?}")
    };
    assert_eq!(sandbox.runtime, Some("Hermes"));
    let Fact::Known(agents) = &sandbox.agents else {
        panic!("{sandbox:?}")
    };
    let by_name = |n: &str| &agents.iter().find(|a| a.agent == n).unwrap().usage;
    let Fact::Known(records) = by_name("default") else {
        panic!("{agents:?}")
    };
    let [model] = records.models.as_slice() else {
        panic!("{records:?}")
    };
    // The old chat is outside the window, and a count the table does not
    // keep is not provided, never 0.
    assert_eq!(model.chats, 1);
    assert_eq!(model.calls, Some(26));
    assert_eq!(model.tokens.input, Some(83087));
    assert_eq!(model.tokens.cache_read, Some(762752));
    assert_eq!(model.tokens.cache_write, None);
    assert_eq!(model.cost.kind, crate::engine::CostKind::Included);
    assert_eq!(records.top[0].title.as_deref(), Some("Weather"));
    assert_eq!(by_name("scout"), &Fact::Absent);
    let left = std::fs::read_dir(&lab.home)
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".enclos-usage-")
        });
    assert!(!left, "the report stayed in the home");
    assert!(lab.audit().contains("usage session"), "{}", lab.audit());
}

/// A stand-in for Hermes's own Python, where the usage reader looks for
/// it: `body` runs with the reader's words (`-I -c <script> <report> ...`),
/// the report's path in `$4`.
fn usage_python(lab: &Lab, body: &str) {
    let bin = lab.home.join(".hermes/tools/python-stub/bin");
    std::fs::create_dir_all(&bin).unwrap();
    crate::test_scripts::write_script(&bin.join("python3"), body);
}

fn usage_of(lab: &Lab) -> Fact<Vec<crate::engine::AgentUsage>> {
    let since = crate::model::Timestamp::from_second(0).unwrap();
    let view = lab.engine.usage(&alice(), Some(&lab.name), since).unwrap();
    view.sandboxes.into_iter().next().unwrap().agents
}

fn report_left(lab: &Lab) -> bool {
    std::fs::read_dir(&lab.home)
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".enclos-usage-")
        })
}

/// The test runtime, reporting its version with `body`, run by `sh` with
/// the report's path as `$1`, read as OpenClaw reads its own.
struct Reporting {
    inner: TestRuntime,
    body: &'static str,
}

impl RuntimeAdapter for Reporting {
    fn kind(&self) -> RuntimeKind {
        RuntimeKind::OpenClaw
    }
    fn version(&self) -> &'static str {
        self.inner.version()
    }
    fn endpoints(&self) -> &'static str {
        self.inner.endpoints()
    }
    fn installer(&self) -> crate::runtime::Installer {
        self.inner.installer()
    }
    fn home_files(&self, backend: BackendKind) -> Vec<crate::runtime::HomeFile> {
        self.inner.home_files(backend)
    }
    fn login(&self) -> String {
        self.inner.login()
    }
    fn create_agent(&self, name: &AgentName) -> SandboxCommand {
        self.inner.create_agent(name)
    }
    fn agent_files(&self, name: &AgentName) -> String {
        self.inner.agent_files(name)
    }
    fn talk(&self, agent: &AgentName) -> String {
        self.inner.talk(agent)
    }
    fn services(&self) -> Vec<crate::runtime::RuntimeService> {
        self.inner.services()
    }
    fn agents_in(
        &self,
        home: &Path,
    ) -> std::result::Result<Vec<RuntimeAgentName>, crate::runtime::Unreadable> {
        self.inner.agents_in(home)
    }
    fn version_command(&self, report: &Path) -> Option<SandboxCommand> {
        let words = vec![
            "sh".into(),
            "-c".into(),
            self.body.into(),
            "sh".into(),
            report.into(),
        ];
        Some(SandboxCommand::new(words))
    }
    fn reported_version(&self, text: &str) -> std::result::Result<String, String> {
        crate::runtime::openclaw::OpenClaw.reported_version(text)
    }
}

fn version_report_left(lab: &Lab) -> bool {
    std::fs::read_dir(&lab.home)
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".enclos-version-")
        })
}

#[test]
fn a_reported_version_is_recorded_and_one_that_cannot_be_read_forgets_the_old() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    let reporting = |body| Reporting {
        inner: TestRuntime::new(lab._dir.path(), INSTALLS),
        body,
    };
    let record = |body, deadline| {
        lab.engine
            .record_reported_version(&alice(), &lab.name, &reporting(body), deadline)
    };
    let recorded = || lab.engine.state.runtime_version(&lab.name).unwrap();
    let v = |s: &str| crate::model::runtime::RuntimeVersion::new(s).unwrap();

    // A runtime that reports no version is not asked.
    let plain = TestRuntime::new(lab._dir.path(), INSTALLS);
    let none = lab
        .engine
        .record_reported_version(&alice(), &lab.name, &plain, None);
    assert_eq!(none, Ok(None));

    let said = "echo 1 plugin loaded > \"$1\"; echo 'OpenClaw 2026.11.5 (3f2a1b0)' >> \"$1\"";
    assert_eq!(record(said, None), Ok(Some(v("2026.11.5"))));
    assert_eq!(recorded(), Some((RuntimeKind::OpenClaw, v("2026.11.5"))));
    assert!(!version_report_left(&lab));
    assert!(lab.audit().contains("reported 2026.11.5"));

    // It fails: what was recorded may be the version it replaced.
    assert_eq!(
        record("exit 3", None),
        Err("its version command exited with 3".into())
    );
    assert_eq!(recorded(), None);
    assert!(
        lab.audit()
            .contains("not reported: its version command exited with 3")
    );

    record(said, None).unwrap();
    let Err(why) = record("echo 1 plugin loaded > \"$1\"", None) else {
        panic!("read a version from no version")
    };
    assert!(why.contains("printed no version"), "{why}");
    assert_eq!(recorded(), None);
    assert!(!version_report_left(&lab));

    // It does not answer: stopped at its deadline.
    record(said, None).unwrap();
    let soon = std::time::Instant::now() + std::time::Duration::from_secs(1);
    let Err(why) = record("sleep 60", Some(soon)) else {
        panic!("waited for a command that does not answer")
    };
    assert!(why.contains("did not answer within"), "{why}");
    assert_eq!(recorded(), None);

    // No time left within the install's limit: not asked at all.
    let past = std::time::Instant::now();
    assert_eq!(
        record(said, Some(past)),
        Err("the install's time limit left no time to ask its version".into())
    );
}

#[test]
fn a_usage_reader_that_fails_says_how_and_leaves_no_report() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    // It exits non-zero without a word: how it ended.
    usage_python(&lab, "exit 3");
    assert_eq!(
        usage_of(&lab),
        Fact::CannotTell("Hermes's usage reader exited with 3".into())
    );
    // It wrote a report, then failed: the report goes all the same.
    usage_python(&lab, "printf '{}' > \"$4\"; exit 1");
    assert!(matches!(usage_of(&lab), Fact::CannotTell(why) if why.contains("exited with 1")));
    assert!(!report_left(&lab));
    // It wrote what is not a report.
    usage_python(&lab, "printf 'not json' > \"$4\"");
    let Fact::CannotTell(why) = usage_of(&lab) else {
        panic!("read")
    };
    assert!(why.starts_with("the usage report is not valid"), "{why}");
    assert!(!report_left(&lab));
    // It could not read at all, and said why, escaped.
    usage_python(
        &lab,
        "printf '{\"format\":1,\"agents\":[],\"error\":\"OSError: \\\\u001b[2J gone\"}' > \"$4\"",
    );
    let Fact::CannotTell(why) = usage_of(&lab) else {
        panic!("read")
    };
    assert_eq!(
        why,
        "Hermes's usage reader could not read: OSError: \\u{1b}[2J gone"
    );
    // Nothing it prints reaches enclos's output: it goes nowhere.
    usage_python(
        &lab,
        "echo printed; echo said >&2; printf '{\"format\":1,\"agents\":[]}' > \"$4\"",
    );
    assert!(matches!(usage_of(&lab), Fact::Known(_)));
}

#[test]
fn usage_of_every_sandbox_leaves_one_not_running_unread_and_runs_nothing_in_it() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    let sessions_before = lab.audit().matches("usage session").count();
    lab.engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let mut record = lab.engine.state.get(&lab.name)?.unwrap();
                record.state = crate::model::sandbox::SandboxState::Stopped;
                lab.engine.state.put(lock, &record)?;
                Ok(())
            },
        )
        .unwrap();
    let since = crate::model::Timestamp::from_second(0).unwrap();
    let view = lab.engine.usage(&alice(), None, since).unwrap();
    let [sandbox] = view.sandboxes.as_slice() else {
        panic!("{view:?}")
    };
    assert!(
        matches!(&sandbox.agents, Fact::CannotTell(why) if why.starts_with("not running; `enclos usage home`")),
        "{sandbox:?}"
    );
    assert_eq!(
        lab.audit().matches("usage session").count(),
        sessions_before
    );
}

#[test]
fn a_native_delete_keeps_the_service_it_calls_and_refuses_without_it() {
    use crate::runtime::ServiceName;
    use crate::service::{ServiceManager, fake::FakeServices};
    use std::io::BufRead;

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = std::rc::Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(std::rc::Rc::clone(&fake))));
    lab_with_profiles(&lab, &["writer", "reader"]);

    // A real listener owned by the fake service manager: pausing the
    // service kills it, and the native command then fails its connection.
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    fake.seed(gateway.as_str());
    let listener = format!(
        "{}$|=1; my $s=listener(INADDR_LOOPBACK); print((sockaddr_in(getsockname($s)))[0], qq(\\n)); while(accept(my $c,$s)){{close $c;}}",
        crate::test_ports::perl_listener()
    );
    let mut server = spawn_unmarked(
        std::process::Command::new("/usr/bin/perl")
            .args(["-MSocket=:all", "-e", &listener])
            .stdout(std::process::Stdio::piped()),
    )
    .unwrap();
    let stdout = server.stdout.take();
    // Register before fallible setup so Lab also reaps the listener if
    // reading/parsing its port or writing the fixture fails.
    fake.jobs.borrow_mut().push((gateway.clone(), server));
    let mut port = String::new();
    std::io::BufReader::new(stdout.unwrap())
        .read_line(&mut port)
        .unwrap();
    let port: u16 = port.trim().parse().unwrap();
    assert!(
        !(crate::model::sandbox::PORT_FIRST..=crate::model::sandbox::PORT_LAST).contains(&port)
    );
    std::fs::write(lab.home.join("gateway-port"), port.to_string()).unwrap();

    let executable = lab.home.join(".local/bin/hermes");
    let script = std::fs::read_to_string(&executable).unwrap().replacen(
        "#!/bin/sh\n",
        "#!/bin/sh\nif [ \"$1 $2\" = \"profile delete\" ]; then\n  /usr/bin/nc -z 127.0.0.1 \"$(cat \"$HOME/gateway-port\")\" || exit 12\nfi\n",
        1,
    );
    std::fs::write(executable, script).unwrap();
    let mut runtime = TestRuntime::new(lab._dir.path(), INSTALLS);
    runtime.delete_mode = AgentDeleteMode::RuntimeService;
    assert_eq!(Hermes.agent_delete_mode(), AgentDeleteMode::PauseRuntime);
    let rm = |who: &str, confirm| {
        lab.engine
            .remove_agent_with(&alice(), &lab.name, &agent(who), false, confirm, &runtime)
    };

    let Planned::DryRun(plan) = rm("writer", Confirm::DryRun).unwrap() else {
        panic!("a dry run removed the agent");
    };
    assert_eq!(
        plan.changes,
        ["delete agent home/writer and its files, with Hermes's own command"]
    );
    assert_eq!(
        done(rm("writer", Confirm::Yes).unwrap()),
        AgentRemoved::Deleted {
            kind: RuntimeKind::Hermes
        }
    );
    assert!(!lab.home.join(".hermes/profiles/writer").exists());
    assert!(fake.stopped.borrow().is_empty());
    assert_eq!(fake.started.borrow().len(), 1);
    assert!(fake.jobs.borrow_mut()[0].1.try_wait().unwrap().is_none());
    assert!(!lab.audit().contains("services remove"));
    assert!(!lab.audit().contains("services start"));

    // Unavailability is a native failure, with the record and files kept;
    // removal never starts the service or substitutes an offline command.
    fake.stop(&gateway).unwrap();
    let error = rm("reader", Confirm::Yes).unwrap_err().to_string();
    assert!(error.contains("exited with 12"), "{error}");
    assert!(lab.home.join(".hermes/profiles/reader").exists());
    assert_eq!(lab.engine.agents(&lab.name).unwrap().len(), 1);
    assert!(fake.started.borrow().is_empty());
}

/// A runtime whose running service refuses its commands from a session,
/// as OpenClaw's gateway does on bubblewrap (#337): with the sandbox
/// stopped, `runtime configure` has nothing to stop or ask; started, its
/// plan and its confirmation say the service stops, asking runs nothing,
/// and confirmed, the service stops before the runtime's commands run and
/// is installed again after them.
#[test]
fn configure_stops_a_service_that_refuses_its_commands_meanwhile() {
    use crate::runtime::ServiceName;
    use crate::service::ServiceLabel;
    use crate::service::fake::FakeServices;
    use std::cell::RefCell;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(Rc::clone(&fake))));
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    let log = lab.home.join("hermes-calls");
    let count = |log: &Path| {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .count()
    };
    let mut runtime = TestRuntime::new(lab._dir.path(), INSTALLS);
    runtime.configure_pauses = true;
    let configure = |confirm, runtime: &TestRuntime| {
        lab.engine
            .configure_agent_with(&alice(), &lab.name, None, None, &[], confirm, runtime)
    };

    // Stopped: nothing to stop, nothing asked.
    done(configure(Confirm::Ask, &runtime).unwrap());
    assert!(fake.stopped.borrow().is_empty());
    assert!(!lab.audit().contains("services remove"));

    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    fake.seed(gateway.as_str());
    let Planned::DryRun(plan) = configure(Confirm::DryRun, &runtime).unwrap() else {
        panic!("a dry run set the agent up");
    };
    assert_eq!(
        plan.changes.first(),
        Some(&format!(
            "stop service {gateway}, which ends a chat in progress"
        ))
    );
    assert_eq!(
        plan.changes.last(),
        Some(&format!("install service {gateway} again"))
    );
    let before = count(&log);
    let err = configure(Confirm::Ask, &runtime).unwrap_err();
    assert!(matches!(err, Error::NeedsConfirmation { .. }), "{err}");
    assert!(
        err.to_string().starts_with(
            "setting up agent home/default, which stops the sandbox's service gateway while Hermes's commands run and so ends a chat in progress, needs confirmation"
        ),
        "{err}"
    );
    assert_eq!(count(&log), before);
    assert!(fake.stopped.borrow().is_empty());

    // Confirmed: the runtime's commands run between the stop and the start.
    let seen: Rc<RefCell<Vec<(&str, usize)>>> = Rc::default();
    for (hook, what) in [(&fake.on_stop, "stop"), (&fake.on_start, "start")] {
        let (seen, log) = (Rc::clone(&seen), log.clone());
        *hook.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
            if l.service() == "gateway" {
                seen.borrow_mut().push((what, count(&log)));
            }
        }));
    }
    done(configure(Confirm::Yes, &runtime).unwrap());
    let after = count(&log);
    assert!(after > before, "the runtime's commands ran");
    assert_eq!(*seen.borrow(), [("stop", before), ("start", after)]);
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    assert!(fake.started.borrow().iter().any(|u| u.label == gateway));
    assert!(
        lab.audit().contains("for runtime configure home/default"),
        "{}",
        lab.audit()
    );

    // A runtime that takes its settings while it runs: nothing stops.
    runtime.configure_pauses = false;
    fake.stopped.borrow_mut().clear();
    done(configure(Confirm::Ask, &runtime).unwrap());
    assert!(fake.stopped.borrow().is_empty());
}

/// OpenClaw's adapter with a local test installer that installs a realistic
/// `openclaw` stub (backed by python3) into `~/.local/share/openclaw/bin/openclaw`.
/// The stub actually reads and mutates `~/.openclaw/openclaw.json`, supports
/// `config set <key> <value> [--strict-json] [--expect-current-absent]`,
/// `agents add <name>`, and `--version`, and records every invocation in
/// `$HOME/openclaw-calls`.
struct TestOpenClaw {
    url: String,
}

impl TestOpenClaw {
    fn new(dir: &Path) -> TestOpenClaw {
        let script = r#"#!/bin/sh
set -eu
mkdir -p "$HOME/.local/share/openclaw/bin" "$HOME/.local/share/openclaw/tools/node/bin"
if [ -f "$HOME/installer-wait-for-policy-edit" ]; then
    : > "$HOME/installer-paused"
    i=0
    while [ ! -f "$HOME/installer-resume" ] && [ $i -lt 300 ]; do
        /bin/sleep 0.05
        i=$((i+1))
    done
fi
if [ -f "$HOME/installer-creates-config-then-fails" ]; then
    mkdir -p "$HOME/.openclaw/agents"
    printf '{}' > "$HOME/.openclaw/openclaw.json"
    exit 12
fi
cat > "$HOME/.local/share/openclaw/tools/node/bin/node" <<'NODE_STUB'
#!/usr/bin/env python3
import json, sys
from pathlib import Path

args = sys.argv[1:]
# transfer.py calls: node --input-type=module -e <source> <op> <agent> <file> <agent_dir> <cred_json>
if "-e" in args:
    idx = args.index("-e")
    rest = args[idx + 2:]
    if rest:
        op = rest[0]
        if op == "check" and len(rest) >= 3:
            Path(rest[2]).write_text(json.dumps("2026.11.5"))
            sys.exit(0)
        if op in ("prepare", "import"):
            sys.exit(0)
sys.stderr.write(f"unexpected node args: {args}\n")
sys.exit(2)
NODE_STUB
chmod 700 "$HOME/.local/share/openclaw/tools/node/bin/node"
cat > "$HOME/.local/share/openclaw/bin/openclaw" <<'STUB'
#!/usr/bin/env python3
import json, os, shutil, sys
from pathlib import Path

home = Path(os.environ["HOME"])
with (home / "openclaw-calls").open("a") as log:
    log.write(" ".join(sys.argv[1:]) + "\n")

args = sys.argv[1:]
if args == ["--version"]:
    print("OpenClaw 2026.11.5 (test)")
    sys.exit(0)

if (home / "openclaw-fails").exists():
    sys.exit(7)

cfg_path = Path(os.environ.get("OPENCLAW_CONFIG_PATH", str(home / ".openclaw" / "openclaw.json")))

def load_cfg():
    if not cfg_path.exists():
        return {}
    return json.loads(cfg_path.read_text())

def save_cfg(data):
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps(data))

def merge_patch(target, patch):
    if not isinstance(patch, dict):
        return patch
    if not isinstance(target, dict):
        target = {}
    out = dict(target)
    for k, v in patch.items():
        if v is None:
            out.pop(k, None)
        elif isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = merge_patch(out[k], v)
        else:
            out[k] = v
    return out

if len(args) >= 4 and args[0] == "config" and args[1] == "set":
    key, raw_val = args[2], args[3]
    flags = args[4:]
    if (home / "openclaw-config-writes-empty-then-fails").exists():
        save_cfg({})
        sys.exit(9)
    if (home / "openclaw-config-writes-corrupt-then-fails").exists():
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text('{"browser":')
        sys.exit(9)
    if (home / "openclaw-config-fails").exists():
        sys.exit(9)
    cfg = load_cfg()
    parts = key.split(".")
    cur = cfg
    exists = True
    for p in parts[:-1]:
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            exists = False
            break
    if exists and isinstance(cur, dict) and parts[-1] in cur:
        if "--expect-current-absent" in flags:
            sys.stderr.write("key already present\n")
            sys.exit(1)
    if "--strict-json" in flags:
        val = json.loads(raw_val)
    else:
        try:
            val = json.loads(raw_val)
        except Exception:
            val = raw_val
    cur = cfg
    for p in parts[:-1]:
        if p not in cur or not isinstance(cur[p], dict):
            cur[p] = {}
        cur = cur[p]
    cur[parts[-1]] = val
    save_cfg(cfg)
    if (home / "openclaw-config-writes-false-then-fails").exists():
        sys.exit(9)
    sys.exit(0)

if len(args) >= 4 and args[0] == "config" and args[1] == "patch" and args[2] == "--file":
    patch = json.loads(Path(args[3]).read_text())
    cfg = merge_patch(load_cfg(), patch)
    save_cfg(cfg)
    sys.exit(0)

if len(args) >= 3 and args[0] == "agents" and args[1] == "add":
    name = args[2]
    if (home / "openclaw-create-fails").exists():
        sys.exit(11)
    cfg = load_cfg()
    agents = cfg.setdefault("agents", {})
    entries = agents.setdefault("entries", {})
    entries.setdefault("main", {})
    entries[name] = {}
    save_cfg(cfg)
    sys.exit(0)

if args[:3] == ["backup", "sqlite", "verify"]:
    sys.exit(0)

if args[:3] == ["backup", "sqlite", "restore"] and "--target" in args:
    snap = Path(args[3])
    target = Path(args[args.index("--target") + 1])
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(snap / "database.sqlite", target)
    sys.exit(0)

if args[:2] == ["plugins", "inspect"]:
    print("[]")
    sys.exit(0)

if args[:2] == ["skills", "list"]:
    print("[]")
    sys.exit(0)

sys.stderr.write(f"unexpected openclaw args: {args}\n")
sys.exit(2)
STUB
chmod 700 "$HOME/.local/share/openclaw/bin/openclaw"
"#;
        let installer = dir.join("openclaw-install.sh");
        std::fs::write(&installer, script).unwrap();
        TestOpenClaw {
            url: format!("file://{}", installer.display()),
        }
    }
}

impl RuntimeAdapter for TestOpenClaw {
    fn kind(&self) -> RuntimeKind {
        RuntimeKind::OpenClaw
    }
    fn version(&self) -> &'static str {
        crate::runtime::openclaw::OpenClaw.version()
    }
    fn endpoints(&self) -> &'static str {
        crate::runtime::openclaw::OpenClaw.endpoints()
    }
    fn installer(&self) -> Installer {
        Installer {
            url: self.url.clone(),
            args: Vec::new(),
        }
    }
    fn home_files(&self, backend: BackendKind) -> Vec<HomeFile> {
        crate::runtime::openclaw::OpenClaw.home_files(backend)
    }
    fn login(&self) -> String {
        crate::runtime::openclaw::OpenClaw.login()
    }
    fn create_agent(&self, name: &AgentName) -> SandboxCommand {
        crate::runtime::openclaw::OpenClaw.create_agent(name)
    }
    fn is_fresh_home(&self, home: &Path) -> std::result::Result<bool, Unreadable> {
        crate::runtime::openclaw::OpenClaw.is_fresh_home(home)
    }
    fn fresh_defaults(
        &self,
        home: &Path,
    ) -> std::result::Result<crate::runtime::FreshDefaults, Unreadable> {
        crate::runtime::openclaw::OpenClaw.fresh_defaults(home)
    }
    fn after_fresh_install(&self) -> Vec<SandboxCommand> {
        crate::runtime::openclaw::OpenClaw.after_fresh_install()
    }
    fn after_create_agent(&self, name: &AgentName) -> Vec<SandboxCommand> {
        crate::runtime::openclaw::OpenClaw.after_create_agent(name)
    }
    fn agent_files(&self, name: &AgentName) -> String {
        crate::runtime::openclaw::OpenClaw.agent_files(name)
    }
    fn talk(&self, agent: &AgentName) -> String {
        crate::runtime::openclaw::OpenClaw.talk(agent)
    }
    fn services(&self) -> Vec<crate::runtime::RuntimeService> {
        crate::runtime::openclaw::OpenClaw.services()
    }
    fn agents_in(&self, home: &Path) -> std::result::Result<Vec<RuntimeAgentName>, Unreadable> {
        crate::runtime::openclaw::OpenClaw.agents_in(home)
    }
    fn default_agent(
        &self,
        home: &Path,
    ) -> std::result::Result<Option<RuntimeAgentName>, Unreadable> {
        crate::runtime::openclaw::OpenClaw.default_agent(home)
    }
    fn configure_pauses(&self, backend: BackendKind) -> bool {
        crate::runtime::openclaw::OpenClaw.configure_pauses(backend)
    }
    fn set_setting(
        &self,
        agent: &RuntimeAgentName,
        key: &str,
        value: &str,
    ) -> Option<SandboxCommand> {
        crate::runtime::openclaw::OpenClaw.set_setting(agent, key, value)
    }
    fn version_command(&self, report: &Path) -> Option<SandboxCommand> {
        crate::runtime::openclaw::OpenClaw.version_command(report)
    }
    fn reported_version(&self, text: &str) -> std::result::Result<String, String> {
        crate::runtime::openclaw::OpenClaw.reported_version(text)
    }
}

fn read_openclaw_allow_legacy_auth(home: &Path) -> Option<serde_json::Value> {
    let path = home.join(".openclaw/openclaw.json");
    let text = std::fs::read_to_string(path).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    value
        .pointer("/browser/extensionRelay/allowLegacyAuth")
        .cloned()
}

#[test]
fn fresh_openclaw_install_disables_legacy_relay_auth_including_implicit_main_adoption() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());

    // Fresh install sets browser.extensionRelay.allowLegacyAuth=false.
    let end = done(
        lab.engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.installed);
    assert_eq!(
        read_openclaw_allow_legacy_auth(&lab.home),
        Some(serde_json::Value::Bool(false)),
        "fresh install must write boolean false"
    );

    // Adopting implicit main keeps the false default without running create.
    let main = done(
        lab.engine
            .add_agent(&alice(), &lab.name, "main".parse().unwrap(), Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(main.how, crate::engine::agents::Added::Adopted);
    assert_eq!(
        read_openclaw_allow_legacy_auth(&lab.home),
        Some(serde_json::Value::Bool(false))
    );

    // Creating a second agent also keeps the false default.
    let scout = done(
        lab.engine
            .add_agent(&alice(), &lab.name, "scout".parse().unwrap(), Confirm::Yes)
            .unwrap(),
    );
    assert!(matches!(
        scout.how,
        crate::engine::agents::Added::Created(_)
    ));
    assert_eq!(
        read_openclaw_allow_legacy_auth(&lab.home),
        Some(serde_json::Value::Bool(false))
    );
}

#[test]
fn openclaw_preserves_existing_settings_and_explicit_true_override_across_create_and_upgrade() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());

    // 1. Fresh install sets false, then operator explicitly overrides to true.
    assert!(
        done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap()
        )
        .installed
    );
    assert_eq!(
        read_openclaw_allow_legacy_auth(&lab.home),
        Some(serde_json::Value::Bool(false))
    );
    done(
        lab.engine
            .add_agent(&alice(), &lab.name, "main".parse().unwrap(), Confirm::Yes)
            .unwrap(),
    );
    let setting: crate::engine::configure::Setting = "browser.extensionRelay.allowLegacyAuth=true"
        .parse()
        .unwrap();
    done(
        lab.engine
            .configure_agent(
                &alice(),
                &lab.name,
                Some(&"main".parse().unwrap()),
                None,
                &[setting],
                Confirm::Yes,
            )
            .unwrap(),
    );
    assert_eq!(
        read_openclaw_allow_legacy_auth(&lab.home),
        Some(serde_json::Value::Bool(true))
    );

    // Creating another agent MUST NOT overwrite the explicit true override.
    done(
        lab.engine
            .add_agent(&alice(), &lab.name, "scout".parse().unwrap(), Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(
        read_openclaw_allow_legacy_auth(&lab.home),
        Some(serde_json::Value::Bool(true)),
        "creating a new agent must not overwrite explicit true override"
    );

    // Reinstalling/upgrading OpenClaw MUST NOT overwrite the explicit true override.
    assert!(
        done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap()
        )
        .installed
    );
    assert_eq!(
        read_openclaw_allow_legacy_auth(&lab.home),
        Some(serde_json::Value::Bool(true)),
        "upgrading OpenClaw must not overwrite explicit true override"
    );

    // 2. Older/pre-existing sandbox with absent key keeps it absent across create and upgrade.
    let old = Lab::new();
    let old_runtime = TestOpenClaw::new(old._dir.path());
    std::fs::create_dir_all(old.home.join(".openclaw")).unwrap();
    std::fs::write(old.home.join(".openclaw/openclaw.json"), "{}").unwrap();
    assert!(
        done(
            old.engine
                .install_runtime_with(&alice(), &old.name, &old_runtime, Confirm::Yes)
                .unwrap()
        )
        .installed
    );
    assert_eq!(
        read_openclaw_allow_legacy_auth(&old.home),
        None,
        "pre-existing openclaw.json must not be mutated on install"
    );
    done(
        old.engine
            .add_agent(&alice(), &old.name, "scout".parse().unwrap(), Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(
        read_openclaw_allow_legacy_auth(&old.home),
        None,
        "creating an agent in a pre-existing sandbox must not mutate absent setting"
    );
}

#[test]
fn openclaw_agent_add_pauses_running_gateway_on_bubblewrap_and_resumes_on_failure() {
    use crate::runtime::ServiceName;
    use crate::service::ServiceLabel;
    use crate::service::fake::FakeServices;
    use std::cell::RefCell;
    use std::rc::Rc;

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let lab = Lab::on_backend(BackendKind::Bubblewrap, Some(Box::new(Rc::clone(&fake))));
    let runtime = TestOpenClaw::new(lab._dir.path());
    assert!(
        done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap()
        )
        .installed
    );
    let log = lab.home.join("openclaw-calls");
    let count = |log: &Path| {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .count()
    };

    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    fake.seed(gateway.as_str());

    // Dry-run shows gateway stopped BEFORE create command, and started again after.
    let Planned::DryRun(plan) = lab
        .engine
        .add_agent(
            &alice(),
            &lab.name,
            "scout".parse().unwrap(),
            Confirm::DryRun,
        )
        .unwrap()
    else {
        panic!("dry run added agent");
    };
    assert_eq!(
        plan.changes.first(),
        Some(&format!(
            "stop service {gateway}, which ends a chat in progress"
        ))
    );
    assert_eq!(
        plan.changes.last(),
        Some(&format!(
            "install service {gateway} again, so that it serves agent home/scout"
        ))
    );

    // Confirmed success: gateway stops before native agent create and starts again after.
    let seen: Rc<RefCell<Vec<(&str, usize)>>> = Rc::default();
    for (hook, what) in [(&fake.on_stop, "stop"), (&fake.on_start, "start")] {
        let (seen, log) = (Rc::clone(&seen), log.clone());
        *hook.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
            if l.service() == "gateway" {
                seen.borrow_mut().push((what, count(&log)));
            }
        }));
    }
    let before = count(&log);
    done(
        lab.engine
            .add_agent(&alice(), &lab.name, "scout".parse().unwrap(), Confirm::Yes)
            .unwrap(),
    );
    let after = count(&log);
    assert!(after > before, "native agent create ran");
    assert_eq!(*seen.borrow(), [("stop", before), ("start", after)]);

    // Failure during native create: gateway still stops before create and resumes afterwards,
    // and no untracked/recorded agent is added.
    seen.borrow_mut().clear();
    std::fs::write(lab.home.join("openclaw-create-fails"), "").unwrap();
    let before_fail = count(&log);
    let err = lab
        .engine
        .add_agent(&alice(), &lab.name, "ranger".parse().unwrap(), Confirm::Yes)
        .unwrap_err();
    assert!(err.to_string().contains("exit 11"), "{err}");
    let after_fail = count(&log);
    assert!(after_fail > before_fail);
    assert_eq!(
        *seen.borrow(),
        [("stop", before_fail), ("start", after_fail)]
    );
    assert!(
        !lab.engine
            .agents(&lab.name)
            .unwrap()
            .iter()
            .any(|a| a.name.as_str() == "ranger")
    );
}

/// The documented change for a sandbox installed before the default: on
/// bubblewrap, with the Gateway installed, `runtime configure` asks first,
/// stops it before OpenClaw's write and installs it again after, and the
/// setting then reads as the boolean OpenClaw's guard needs, other settings
/// kept. Later agents leave it as it is.
#[test]
fn openclaw_existing_sandbox_migrates_with_runtime_configure_around_a_stopped_gateway() {
    use crate::runtime::ServiceName;
    use crate::service::ServiceLabel;
    use crate::service::fake::FakeServices;
    use std::cell::RefCell;
    use std::rc::Rc;

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let lab = Lab::on_backend(BackendKind::Bubblewrap, Some(Box::new(Rc::clone(&fake))));
    let runtime = TestOpenClaw::new(lab._dir.path());
    std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
    std::fs::write(
        lab.home.join(".openclaw/openclaw.json"),
        r#"{"gateway":{"mode":"local"}}"#,
    )
    .unwrap();
    assert!(
        done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap()
        )
        .installed
    );
    assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    fake.seed(gateway.as_str());

    let main: AgentName = "main".parse().unwrap();
    let setting = || -> crate::engine::configure::Setting {
        "browser.extensionRelay.allowLegacyAuth=false"
            .parse()
            .unwrap()
    };
    let configure = |confirm| {
        lab.engine.configure_agent(
            &alice(),
            &lab.name,
            Some(&main),
            None,
            &[setting()],
            confirm,
        )
    };
    assert!(matches!(
        configure(Confirm::Ask),
        Err(Error::NeedsConfirmation { .. })
    ));
    let Planned::DryRun(plan) = configure(Confirm::DryRun).unwrap() else {
        panic!("a dry run configured");
    };
    let at = |text: &str| {
        plan.changes
            .iter()
            .position(|c| c.contains(text))
            .unwrap_or_else(|| panic!("{text} in {:?}", plan.changes))
    };
    let write = at("openclaw config set browser.extensionRelay.allowLegacyAuth false");
    assert!(at(&format!("stop service {gateway}")) < write);
    assert!(write < at(&format!("install service {gateway} again")));
    assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);

    let log = lab.home.join("openclaw-calls");
    let writes = |log: &Path| {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .filter(|l| l.starts_with("config set browser.extensionRelay.allowLegacyAuth"))
            .count()
    };
    let seen: Rc<RefCell<Vec<(&str, usize)>>> = Rc::default();
    for (hook, what) in [(&fake.on_stop, "stop"), (&fake.on_start, "start")] {
        let (seen, log) = (Rc::clone(&seen), log.clone());
        *hook.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
            if l.service() == "gateway" {
                seen.borrow_mut().push((what, writes(&log)));
            }
        }));
    }
    done(configure(Confirm::Yes).unwrap());
    assert_eq!(*seen.borrow(), [("stop", 0), ("start", 1)]);
    assert_eq!(
        read_openclaw_allow_legacy_auth(&lab.home),
        Some(serde_json::Value::Bool(false))
    );
    assert_eq!(
        runtime.fresh_defaults(&lab.home),
        Ok(crate::runtime::FreshDefaults::Applied),
        "OpenClaw's settings, as enclos parses them, hold the boolean"
    );
    let cfg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(cfg.pointer("/gateway/mode"), Some(&"local".into()));

    *fake.on_stop.borrow_mut() = None;
    *fake.on_start.borrow_mut() = None;
    for agent in ["main", "scout"] {
        done(
            lab.engine
                .add_agent(&alice(), &lab.name, agent.parse().unwrap(), Confirm::Yes)
                .unwrap(),
        );
    }
    assert_eq!(
        read_openclaw_allow_legacy_auth(&lab.home),
        Some(serde_json::Value::Bool(false))
    );
    assert_eq!(writes(&log), 1, "agent add writes the setting no more");
}

#[test]
fn openclaw_fresh_install_init_failure_rolls_back_and_retry_applies_default() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());

    // 1. Installer creates `.openclaw/openclaw.json` (`{}`) and `.openclaw/agents/`
    // before failing: `undo_install` keeps the sandbox home. A failed session
    // does not show the installer ran (its wrapper may have failed first), so
    // enclos cannot tell whose those files are: the retry refuses rather than
    // set a default over them, and leaves the home as it is.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        std::fs::write(lab.home.join("installer-creates-config-then-fails"), "").unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(!end.installed);
        assert_eq!(end.record_left.as_deref(), Some(record.as_path()));
        assert_eq!(lab.runtime(), None);
        assert!(lab.home.join(".openclaw/openclaw.json").exists());
        assert!(lab.home.join(".openclaw/agents").exists());
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);

        std::fs::remove_file(lab.home.join("installer-creates-config-then-fails")).unwrap();
        let left = std::fs::read(&record).unwrap();
        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap_err();
        assert!(
            err.to_string().contains("never saw that installer succeed"),
            "{err}"
        );
        assert_eq!(lab.runtime(), None);
        assert_eq!(std::fs::read(&record).unwrap(), left);
        assert_eq!(
            std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
            "{}"
        );
        assert!(!lab.home.join("openclaw-calls").exists());
    }

    // 2. Interrupted init that created `.openclaw/openclaw.json` without the key
    // and failed: retry must still apply `false`.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let Planned::DryRun(fresh_plan) = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::DryRun)
            .unwrap()
        else {
            panic!("dry run installed");
        };
        assert!(
            fresh_plan.changes.iter().any(|c| c.contains(
                "browser.extensionRelay.allowLegacyAuth false --strict-json --expect-current-absent"
            )),
            "{:?}",
            fresh_plan.changes
        );

        std::fs::write(lab.home.join("openclaw-config-writes-empty-then-fails"), "").unwrap();
        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap_err();
        assert!(
            err.to_string().contains("exited with 9")
                && err
                    .to_string()
                    .contains("Nothing was recorded as installed"),
            "{err}"
        );
        assert_eq!(lab.runtime(), None);
        assert!(lab.home.join(".openclaw/openclaw.json").exists());
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);

        std::fs::remove_file(lab.home.join("openclaw-config-writes-empty-then-fails")).unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(lab.runtime(), Some(RuntimeKind::OpenClaw));
        assert_eq!(
            read_openclaw_allow_legacy_auth(&lab.home),
            Some(serde_json::Value::Bool(false))
        );

        // Dry-run of a subsequent upgrade does NOT plan fresh-install initialization.
        let Planned::DryRun(upgrade_plan) = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::DryRun)
            .unwrap()
        else {
            panic!("dry run installed");
        };
        assert!(
            !upgrade_plan
                .changes
                .iter()
                .any(|c| c.contains("browser.extensionRelay.allowLegacyAuth")),
            "{:?}",
            upgrade_plan.changes
        );
    }

    // 3. Interrupted init that committed `allowLegacyAuth: false` before failing/timing out:
    // retry recognizes the default is already satisfied instead of failing on
    // `--expect-current-absent`, and records OpenClaw installed with `false`.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        std::fs::write(lab.home.join("openclaw-config-writes-false-then-fails"), "").unwrap();
        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap_err();
        assert!(err.to_string().contains("exited with 9"), "{err}");
        assert_eq!(lab.runtime(), None);
        assert_eq!(
            read_openclaw_allow_legacy_auth(&lab.home),
            Some(serde_json::Value::Bool(false))
        );

        std::fs::remove_file(lab.home.join("openclaw-config-writes-false-then-fails")).unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(lab.runtime(), Some(RuntimeKind::OpenClaw));
        assert_eq!(
            read_openclaw_allow_legacy_auth(&lab.home),
            Some(serde_json::Value::Bool(false))
        );
    }

    // 4. Partially-written/corrupt `openclaw.json` from an interrupted init fails
    // closed on retry instead of silently skipping initialization.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        std::fs::write(
            lab.home.join("openclaw-config-writes-corrupt-then-fails"),
            "",
        )
        .unwrap();
        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap_err();
        assert!(err.to_string().contains("exited with 9"), "{err}");
        assert_eq!(lab.runtime(), None);

        std::fs::remove_file(lab.home.join("openclaw-config-writes-corrupt-then-fails")).unwrap();
        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap_err();
        assert!(
            err.to_string().contains("invalid OpenClaw JSON5 settings")
                && err
                    .to_string()
                    .contains("Nothing was recorded as installed"),
            "{err}"
        );
        assert_eq!(lab.runtime(), None);
    }

    // 5. A person sets `true` by hand after a fresh install failed: the retry
    // keeps it, runs no fresh-install write over it, installs, and says so in
    // its end and its audit entry rather than refusing.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        std::fs::write(lab.home.join("openclaw-config-writes-empty-then-fails"), "").unwrap();
        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap_err();
        assert!(err.to_string().contains("exited with 9"), "{err}");
        assert!(lab.engine.fresh_install_record(&lab.name).exists());
        std::fs::remove_file(lab.home.join("openclaw-config-writes-empty-then-fails")).unwrap();
        std::fs::write(
            lab.home.join(".openclaw/openclaw.json"),
            r#"{"gateway":{"mode":"local"},"browser":{"extensionRelay":{"allowLegacyAuth":true}}}"#,
        )
        .unwrap();
        let calls = || std::fs::read_to_string(lab.home.join("openclaw-calls")).unwrap();
        let writes_before = calls().matches("config set").count();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(lab.runtime(), Some(RuntimeKind::OpenClaw));
        assert_eq!(
            end.kept.as_deref(),
            Some("browser.extensionRelay.allowLegacyAuth is true")
        );
        assert_eq!(
            calls().matches("config set").count(),
            writes_before,
            "no fresh-install write runs over a value a person set"
        );
        assert_eq!(
            read_openclaw_allow_legacy_auth(&lab.home),
            Some(serde_json::Value::Bool(true)),
            "retry must never overwrite an explicit true"
        );
        let cfg: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(cfg.pointer("/gateway/mode"), Some(&"local".into()));
        assert_eq!(
            lab.summary("runtime installed"),
            "recorded; fresh-install default not set, as browser.extensionRelay.allowLegacyAuth is true: kept as it is"
        );
        assert!(!lab.engine.fresh_install_record(&lab.name).exists());

        // An upgrade afterwards neither warns again nor touches it.
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(end.kept, None);
        assert_eq!(
            read_openclaw_allow_legacy_auth(&lab.home),
            Some(serde_json::Value::Bool(true))
        );
    }
}

/// The record names the runtime whose fresh install began, whole, beside the
/// home where the sandbox cannot write; a crash while writing it leaves at
/// most a part beside it, which the next attempt writes over and removes.
#[test]
fn the_fresh_install_record_is_written_whole_and_an_interrupted_write_is_retried() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());

    // A failed attempt leaves the whole record, private to the host's user,
    // outside the home, and no part beside it.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        assert!(!record.starts_with(&lab.home));
        std::fs::write(lab.home.join("installer-creates-config-then-fails"), "").unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(!end.installed);
        let written = std::fs::read_to_string(&record).unwrap();
        let instance_id = lab
            .engine
            .state
            .get(&lab.name)
            .unwrap()
            .unwrap()
            .instance_id;
        assert!(written.starts_with("v2\nruntime=openclaw\n"), "{written}");
        assert!(
            written.contains(&format!("instance={instance_id}\n")),
            "{written}"
        );
        assert!(written.contains("attempt="), "{written}");
        // The installer session failed, which does not show the installer
        // ran (its wrapper may have failed first): the record stays
        // `started`, which a retry refuses, and the failed end says so.
        assert!(written.contains("phase=started\n"), "{written}");
        assert_eq!(end.record_left.as_deref(), Some(record.as_path()));
        assert_eq!(
            std::fs::metadata(&record).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!record.with_extension("new").exists());
    }

    // enclos stopped while writing the record, before the rename: the part
    // is beside it and no record, and the installer has not run, so the home
    // is still fresh. The retry treats it as fresh, sets `false`, and leaves
    // neither file.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        std::fs::write(record.with_extension("new"), "open").unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(
            read_openclaw_allow_legacy_auth(&lab.home),
            Some(serde_json::Value::Bool(false))
        );
        assert!(!record.exists());
        assert!(!record.with_extension("new").exists());
    }

    // enclos stopped after the installer exited 0 and wrote native files,
    // the `succeeded` v2 record whole and bound to this sandbox instance (as
    // a kill during the fresh-install default leaves it, with no undo): the
    // retry still owes the default, and sets it.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let started = v2_fresh_install_record(
            &lab,
            RuntimeKind::OpenClaw,
            crate::engine::runtime::FreshInstallPhase::Succeeded,
            None,
        );
        std::fs::write(&record, &started).unwrap();
        std::fs::create_dir_all(lab.home.join(".openclaw/agents")).unwrap();
        std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(end.kept, None);
        assert_eq!(
            read_openclaw_allow_legacy_auth(&lab.home),
            Some(serde_json::Value::Bool(false))
        );
        assert!(!record.exists());
    }
}

/// A record enclos did not write whole is refused, not guessed at: the
/// install changes nothing. One naming another runtime is not OpenClaw's.
#[test]
fn an_invalid_fresh_install_record_is_refused_and_another_runtimes_is_not_this_ones() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    for invalid in ["", "openclaw", "open", "OpenClaw\n", "openclaw\nopenclaw\n"] {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        std::fs::write(&record, invalid).unwrap();
        std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
        std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
        let policy = lab.engine.policy(&lab.name).unwrap().version.version;
        let entries = lab.engine.audit(None).unwrap().len();
        for confirm in [Confirm::DryRun, Confirm::Yes] {
            let err = lab
                .engine
                .install_runtime_with(&alice(), &lab.name, &runtime, confirm)
                .unwrap_err();
            assert!(
                err.to_string().contains("does not name a runtime"),
                "{invalid:?}: {err}"
            );
        }
        assert_eq!(lab.runtime(), None);
        assert_eq!(
            lab.engine.policy(&lab.name).unwrap().version.version,
            policy
        );
        assert_eq!(lab.engine.audit(None).unwrap().len(), entries);
        assert!(!lab.home.join("openclaw-calls").exists(), "nothing ran");
        assert_eq!(std::fs::read_to_string(&record).unwrap(), invalid);
    }

    // Hermes's record says nothing of OpenClaw's files: they predate this
    // install, which keeps them as they are; recording OpenClaw then
    // removes the record.
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    std::fs::write(&record, "hermes\n").unwrap();
    std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
    std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
    let end = done(
        lab.engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.installed);
    assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);
    assert!(!record.exists());
}

/// A fresh-install record that cannot be written fails the install before
/// it changes anything: the active policy, its version, its history and
/// `policy.toml` stay as they were, the installer never runs, and no audit
/// entry says a policy was applied.
#[test]
fn a_fresh_install_record_that_cannot_be_written_leaves_the_policy_as_it_was() {
    use crate::model::audit::AuditResult;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    // The part cannot be opened as a file.
    std::fs::create_dir(record.with_extension("new")).unwrap();
    let before = lab.engine.policy(&lab.name).unwrap();
    let toml = lab.engine.layout.read_policy("home").unwrap();
    let history = lab.engine.state.policy_history(&lab.name).unwrap().len();

    let err = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot write the fresh-install record"),
        "{err}"
    );

    let after = lab.engine.policy(&lab.name).unwrap();
    assert_eq!(after.version.version, before.version.version);
    assert_eq!(after.snapshot.id, before.snapshot.id);
    assert_eq!(after.snapshot.policy, before.snapshot.policy);
    assert_eq!(lab.engine.layout.read_policy("home").unwrap(), toml);
    assert_eq!(
        lab.engine.state.policy_history(&lab.name).unwrap().len(),
        history
    );
    assert_eq!(lab.runtime(), None);
    assert!(!record.exists());
    assert!(!lab.home.join("openclaw-calls").exists(), "nothing ran");

    let entries = lab.engine.audit(None).unwrap();
    let install = entries
        .iter()
        .rfind(|e| e.intent.command == "runtime install")
        .expect("an audit entry for the attempt");
    let outcome = &install
        .finished
        .as_ref()
        .expect("its entry is closed")
        .outcome;
    assert_eq!(outcome.result, AuditResult::Failed, "{outcome:?}");
    assert!(
        outcome
            .message
            .contains("cannot write the fresh-install record"),
        "{outcome:?}"
    );
    assert!(
        !entries
            .iter()
            .any(|e| e.intent.command == "runtime installed"),
        "nothing was recorded"
    );
}

/// A directory-sync failure after the fresh-install record is renamed into
/// place rolls back the newly published record so a later retry after native
/// settings appear does not mistake it for genuine fresh-install provenance.
#[test]
fn post_rename_sync_failure_rolls_back_new_record_and_retry_preserves_appearing_settings() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    let before = lab.engine.policy(&lab.name).unwrap().version.version;

    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    let mut syncs = 0u32;
    ops.sync_dir = Box::new(move |dir| {
        syncs += 1;
        if syncs == 1 {
            Err(std::io::Error::other("injected directory sync failure"))
        } else {
            dir.sync_all()
        }
    });
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    assert!(
        !matches!(err, Error::CleanupFailed { .. }),
        "clean rollback should not report CleanupFailed: {err}"
    );
    assert!(
        err.to_string().contains("injected directory sync failure"),
        "{err}"
    );
    assert_eq!(
        lab.engine.policy(&lab.name).unwrap().version.version,
        before
    );
    assert_eq!(lab.runtime(), None);
    assert!(!lab.home.join("openclaw-calls").exists(), "nothing ran");
    assert!(
        !record.exists(),
        "rolled back newly published record after post-rename sync failure"
    );

    // Native settings appear before the retry: the real retry must preserve
    // them and not apply fresh-install defaults.
    std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
    std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
    let end = done(
        lab.engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.installed);
    assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);
    assert_eq!(
        std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
        "{}"
    );
}

/// Genuine prior fresh-install provenance survives a post-rename sync failure:
/// a matching record from an earlier attempt is not rewritten at all, and a
/// different runtime's record is restored on rollback.
#[test]
fn post_rename_sync_failure_preserves_preexisting_same_and_different_runtime_records() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());

    // Same-runtime prior succeeded record: already recorded by an earlier
    // attempt whose installer exited 0 on this sandbox instance, so it is
    // kept untouched without rewriting during prepare/start/spawn; directory
    // sync runs only after final removal once the runtime is recorded.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let started = v2_fresh_install_record(
            &lab,
            RuntimeKind::OpenClaw,
            crate::engine::runtime::FreshInstallPhase::Succeeded,
            None,
        );
        std::fs::write(&record, &started).unwrap();
        std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
        std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();

        let record_for_hook = record.clone();
        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        ops.sync_dir = Box::new(move |dir| {
            assert!(
                !record_for_hook.exists(),
                "pre-existing succeeded record must not be rewritten or dir-synced before final clear"
            );
            dir.sync_all()
        });
        let end = done(
            lab.engine
                .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(
            read_openclaw_allow_legacy_auth(&lab.home),
            Some(serde_json::Value::Bool(false))
        );
        assert!(!record.exists());
    }

    // Different-runtime prior record: post-rename sync failure restores the
    // prior runtime's record instead of leaving OpenClaw's or deleting it.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        std::fs::write(&record, "hermes\n").unwrap();
        let before = lab.engine.policy(&lab.name).unwrap().version.version;

        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        let mut syncs = 0u32;
        ops.sync_dir = Box::new(move |dir| {
            syncs += 1;
            if syncs == 1 {
                Err(std::io::Error::other("injected directory sync failure"))
            } else {
                dir.sync_all()
            }
        });
        let err = lab
            .engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap_err();
        assert!(
            !matches!(err, Error::CleanupFailed { .. }),
            "clean rollback should not report CleanupFailed: {err}"
        );
        assert!(
            err.to_string().contains("injected directory sync failure"),
            "{err}"
        );
        assert_eq!(
            lab.engine.policy(&lab.name).unwrap().version.version,
            before
        );
        assert_eq!(lab.runtime(), None);
        assert!(!lab.home.join("openclaw-calls").exists(), "nothing ran");
        assert_eq!(std::fs::read_to_string(&record).unwrap(), "hermes\n");

        // Native settings appear before the retry: real retry sees Hermes's
        // record (not OpenClaw's) and preserves the appearing settings.
        std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
        std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);
        assert_eq!(
            std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
            "{}"
        );
        assert!(!record.exists());
    }
}

/// When rolling back a newly published record after a post-rename sync failure
/// also fails, the error reports the cleanup failure accurately and disarms
/// the leftover record so a retry cannot silently mistake it for real
/// fresh-install provenance.
#[test]
fn post_rename_sync_failure_with_rollback_failure_reports_cleanup_and_blocks_false_retry() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());

    // No prior record: remove fails during rollback.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let before = lab.engine.policy(&lab.name).unwrap().version.version;

        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        ops.sync_dir = Box::new(|_| Err(std::io::Error::other("injected directory sync failure")));
        ops.remove_file =
            Box::new(|_| Err(std::io::Error::other("injected rollback unlink failure")));
        let err = lab
            .engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap_err();
        let Error::CleanupFailed { error, left } = &err else {
            panic!("expected CleanupFailed, got: {err}");
        };
        assert!(
            error
                .to_string()
                .contains("injected directory sync failure"),
            "{err}"
        );
        assert!(left.contains("injected rollback unlink failure"), "{left}");
        assert_eq!(
            lab.engine.policy(&lab.name).unwrap().version.version,
            before
        );
        assert_eq!(lab.runtime(), None);
        assert!(!lab.home.join("openclaw-calls").exists(), "nothing ran");
        assert!(record.exists(), "unlink failed so file remains");
        assert_ne!(
            std::fs::read_to_string(&record).unwrap(),
            "openclaw\n",
            "leftover record must be disarmed so retry cannot mistake it for real provenance"
        );

        // Native settings appear and the user retries without removing the
        // leftover record: retry must refuse instead of silently applying
        // fresh-install defaults.
        std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
        std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
        let retry_err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap_err();
        assert!(
            retry_err.to_string().contains("fresh-install record"),
            "{retry_err}"
        );
        assert_eq!(lab.runtime(), None);
        assert!(!lab.home.join("openclaw-calls").exists(), "nothing ran");
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);

        // Once the disarmed record is removed, retry succeeds and preserves
        // the appearing settings without applying fresh defaults.
        std::fs::remove_file(&record).unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);
        assert_eq!(
            std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
            "{}"
        );
    }

    // Pre-existing different-runtime record: restore rename fails during rollback.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        std::fs::write(&record, "hermes\n").unwrap();
        let before = lab.engine.policy(&lab.name).unwrap().version.version;

        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        ops.sync_dir = Box::new(|_| Err(std::io::Error::other("injected directory sync failure")));
        let mut renames = 0u32;
        ops.rename_file = Box::new(move |from, to| {
            renames += 1;
            if renames == 1 {
                std::fs::rename(from, to)
            } else {
                Err(std::io::Error::other("injected rollback restore failure"))
            }
        });
        let err = lab
            .engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap_err();
        let Error::CleanupFailed { error, left } = &err else {
            panic!("expected CleanupFailed, got: {err}");
        };
        assert!(
            error
                .to_string()
                .contains("injected directory sync failure"),
            "{err}"
        );
        assert!(left.contains("injected rollback restore failure"), "{left}");
        assert!(left.contains("hermes"), "{left}");
        assert_eq!(
            lab.engine.policy(&lab.name).unwrap().version.version,
            before
        );
        assert_ne!(std::fs::read_to_string(&record).unwrap(), "openclaw\n");

        std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
        std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
        let retry_err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap_err();
        assert!(
            retry_err.to_string().contains("fresh-install record"),
            "{retry_err}"
        );
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);
    }
}

/// The record is written before the policy is saved. A policy that cannot be
/// saved then takes back the record this attempt wrote, as nothing ran in the
/// home, and keeps the one an earlier attempt left, whose installer did.
#[test]
fn a_policy_that_cannot_be_saved_keeps_the_fresh_install_record_as_it_was() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    for earlier in [false, true] {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let earlier_bytes = if earlier {
            let text = v2_fresh_install_record(
                &lab,
                RuntimeKind::OpenClaw,
                crate::engine::runtime::FreshInstallPhase::Succeeded,
                None,
            );
            std::fs::write(&record, &text).unwrap();
            std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
            std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
            Some(text)
        } else {
            None
        };
        // `policy.toml` cannot be replaced.
        let policy_file = lab.engine.layout.policy_file("home");
        std::fs::create_dir(policy_file.with_extension("toml.new")).unwrap();
        let before = lab.engine.policy(&lab.name).unwrap().version.version;

        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap_err();
        assert!(err.to_string().contains("policy.toml.new"), "{err}");
        assert_eq!(
            lab.engine.policy(&lab.name).unwrap().version.version,
            before
        );
        assert_eq!(lab.runtime(), None);
        assert!(!lab.home.join("openclaw-calls").exists(), "nothing ran");
        assert!(!record.with_extension("new").exists());
        match earlier_bytes {
            None => assert!(!record.exists(), "this attempt's record is taken back"),
            Some(text) => assert_eq!(std::fs::read_to_string(&record).unwrap(), text),
        }
    }
}

/// When saving policy fails with a foreign prior fresh-install record on disk,
/// rollback restores the prior record's exact bytes; if restoring fails, the
/// error reports the cleanup failure and disarms the replacement record so a
/// retry cannot mistake it for this runtime's fresh-install provenance.
#[test]
fn policy_save_failure_with_foreign_prior_record_restores_or_reports_cleanup_error() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());

    // Clean rollback: foreign prior record is restored verbatim.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let prior_bytes = b"hermes\n";
        std::fs::write(&record, prior_bytes).unwrap();
        let policy_file = lab.engine.layout.policy_file("home");
        std::fs::create_dir(policy_file.with_extension("toml.new")).unwrap();
        let before = lab.engine.policy(&lab.name).unwrap().version.version;

        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap_err();
        assert!(
            !matches!(err, Error::CleanupFailed { .. }),
            "clean rollback should not report CleanupFailed: {err}"
        );
        assert!(err.to_string().contains("policy.toml.new"), "{err}");
        assert_eq!(
            lab.engine.policy(&lab.name).unwrap().version.version,
            before
        );
        assert_eq!(lab.runtime(), None);
        assert!(!lab.home.join("openclaw-calls").exists(), "nothing ran");
        assert!(!record.with_extension("new").exists());
        assert_eq!(std::fs::read(&record).unwrap(), prior_bytes);

        // Fix policy-save obstruction and populate native settings: retry sees
        // Hermes's restored record (not OpenClaw's) and preserves settings.
        std::fs::remove_dir(policy_file.with_extension("toml.new")).unwrap();
        std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
        std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);
        assert_eq!(
            std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
            "{}"
        );
        assert!(!record.exists());
    }

    // Rollback restore failure during policy-save failure: CleanupFailed is
    // reported and the replacement record is disarmed.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        std::fs::write(&record, "hermes\n").unwrap();
        let policy_file = lab.engine.layout.policy_file("home");
        std::fs::create_dir(policy_file.with_extension("toml.new")).unwrap();
        let before = lab.engine.policy(&lab.name).unwrap().version.version;

        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        let mut renames = 0u32;
        ops.rename_file = Box::new(move |from, to| {
            renames += 1;
            if renames == 1 {
                std::fs::rename(from, to)
            } else {
                Err(std::io::Error::other(
                    "injected policy-save restore failure",
                ))
            }
        });
        let err = lab
            .engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap_err();
        let Error::CleanupFailed { error, left } = &err else {
            panic!("expected CleanupFailed, got: {err}");
        };
        assert!(error.to_string().contains("policy.toml.new"), "{err}");
        assert!(
            left.contains("injected policy-save restore failure"),
            "{left}"
        );
        assert!(left.contains("hermes"), "{left}");
        assert_eq!(
            lab.engine.policy(&lab.name).unwrap().version.version,
            before
        );
        assert_eq!(lab.runtime(), None);
        assert!(!lab.home.join("openclaw-calls").exists(), "nothing ran");
        assert_ne!(std::fs::read_to_string(&record).unwrap(), "openclaw\n");

        std::fs::remove_dir(policy_file.with_extension("toml.new")).unwrap();
        std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
        std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
        let retry_err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap_err();
        assert!(
            retry_err.to_string().contains("fresh-install record"),
            "{retry_err}"
        );
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);
    }
}

/// Syncing the sandbox folder after unlinking a newly written record or
/// restoring a foreign prior record during rollback must not silently discard
/// errors: it reports CleanupFailed truthfully without claiming live state
/// stayed unchanged.
#[test]
fn rollback_folder_sync_failure_reports_cleanup_failed_truthfully() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());

    // No prior record, policy save fails, rollback unlink succeeds, folder sync fails.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let policy_file = lab.engine.layout.policy_file("home");
        std::fs::create_dir(policy_file.with_extension("toml.new")).unwrap();

        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        let mut syncs = 0u32;
        ops.sync_dir = Box::new(move |dir| {
            syncs += 1;
            if syncs == 1 {
                dir.sync_all()
            } else {
                Err(std::io::Error::other("injected unlink folder sync failure"))
            }
        });
        let err = lab
            .engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap_err();
        let Error::CleanupFailed { error, left } = &err else {
            panic!("expected CleanupFailed on rollback unlink folder sync failure, got: {err}");
        };
        assert!(error.to_string().contains("policy.toml.new"), "{err}");
        assert!(
            left.contains("injected unlink folder sync failure"),
            "{left}"
        );
        assert!(
            left.contains("removed"),
            "must truthfully report the file was removed in live state: {left}"
        );
        assert!(!record.exists(), "unlink succeeded in live state");
    }

    // Foreign prior record, policy save fails, restore rename succeeds, folder sync fails.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        std::fs::write(&record, "hermes\n").unwrap();
        let policy_file = lab.engine.layout.policy_file("home");
        std::fs::create_dir(policy_file.with_extension("toml.new")).unwrap();

        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        let mut syncs = 0u32;
        ops.sync_dir = Box::new(move |dir| {
            syncs += 1;
            if syncs == 1 {
                dir.sync_all()
            } else {
                Err(std::io::Error::other(
                    "injected restore folder sync failure",
                ))
            }
        });
        let err = lab
            .engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap_err();
        let Error::CleanupFailed { error, left } = &err else {
            panic!("expected CleanupFailed on rollback restore folder sync failure, got: {err}");
        };
        assert!(error.to_string().contains("policy.toml.new"), "{err}");
        assert!(
            left.contains("injected restore folder sync failure"),
            "{left}"
        );
        assert!(left.contains("hermes"), "{left}");
        assert!(
            left.contains("put back"),
            "must truthfully report the prior record was put back in live state: {left}"
        );
        assert_eq!(
            std::fs::read_to_string(&record).unwrap(),
            "hermes\n",
            "restore rename succeeded in live state"
        );
    }

    // Post-rename sync fails AND rollback folder sync fails (no prior record).
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);

        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        ops.sync_dir = Box::new(|_| Err(std::io::Error::other("injected persistent sync failure")));
        let err = lab
            .engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap_err();
        let Error::CleanupFailed { error, left } = &err else {
            panic!("expected CleanupFailed when both syncs fail, got: {err}");
        };
        assert!(
            error
                .to_string()
                .contains("injected persistent sync failure"),
            "{err}"
        );
        assert!(left.contains("injected persistent sync failure"), "{left}");
        assert!(!record.exists(), "unlink succeeded in live state");
    }
}

/// The installer succeeded and the runtime is recorded, then the
/// fresh-install record cannot be removed: the install fails saying what it
/// did and how to recover, its policy is resolved with the runtime's
/// destinations, and the settings already in the home stay as they were.
#[test]
fn a_fresh_install_record_that_cannot_be_removed_fails_after_recording_the_runtime() {
    use crate::model::audit::AuditResult;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    // Settings already in the home: not a fresh install.
    std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
    std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
    let record = lab.engine.fresh_install_record(&lab.name);
    // A part that cannot be removed as a file.
    std::fs::create_dir(record.with_extension("new")).unwrap();
    let before = lab.engine.policy(&lab.name).unwrap().version.version;

    let err = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
        .unwrap_err();
    let Error::FailedAfter { error, done } = &err else {
        panic!("not said as done: {err}");
    };
    assert!(
        error
            .to_string()
            .contains("cannot remove the fresh-install record"),
        "{err}"
    );
    assert!(
        done.contains("recording openclaw as installed in sandbox home"),
        "{done}"
    );
    assert!(
        done.contains("enclos runtime install openclaw --sandbox home"),
        "{done}"
    );

    assert_eq!(lab.runtime(), Some(RuntimeKind::OpenClaw));
    assert!(lab.engine.policy(&lab.name).unwrap().version.version > before);
    assert!(lab.allows("registry.npmjs.org"));
    assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);
    assert_eq!(
        std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
        "{}"
    );

    let entries = lab.engine.audit(None).unwrap();
    let installed = entries
        .iter()
        .rfind(|e| e.intent.command == "runtime installed")
        .expect("an audit entry for recording it");
    let outcome = &installed
        .finished
        .as_ref()
        .expect("its entry is closed")
        .outcome;
    assert_eq!(outcome.result, AuditResult::Failed, "{outcome:?}");
    assert!(
        outcome
            .message
            .contains("after recording openclaw as installed"),
        "{outcome:?}"
    );
}

/// A live policy edit made while the installer runs is resolved without the
/// runtime's destinations (since the runtime is not recorded yet). Even when
/// removing the fresh-install record fails afterwards, the final
/// `resolve_with_runtime` restores the runtime's destinations alongside the
/// mid-installer edit, and the recovery guidance explains that retrying runs
/// the installer again (without falsely claiming a pending policy exists).
#[test]
fn mid_installer_live_policy_edit_is_reresolved_even_on_marker_clear_failure() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
    std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
    // Keep listening off so a live network edit during the install does not
    // differ in `listen` (which would require a restart / pending policy).
    let init_policy = lab.engine.layout.read_policy("home").unwrap();
    let mut init_doc = init_policy.parse::<toml_edit::DocumentMut>().unwrap();
    init_doc["network"]["listen"] = toml_edit::value(false);
    let init_after = init_doc.to_string();
    lab.engine
        .policy_edit(&alice(), &lab.name, &init_policy, &init_after, Confirm::Yes)
        .unwrap();
    let record = lab.engine.fresh_install_record(&lab.name);
    std::fs::create_dir(record.with_extension("new")).unwrap();
    std::fs::write(lab.home.join("installer-wait-for-policy-edit"), "").unwrap();

    let home = lab.home.clone();
    let layout = lab.engine.layout.clone();
    let name = lab.name.clone();
    let editor = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !home.join("installer-paused").exists() {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(30),
                "installer never paused"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let other = super::engine_on(
            vec![Box::new(FakeBackend::available(BackendKind::Seatbelt))],
            layout,
        );
        let before = other.layout.read_policy("home").unwrap();
        let mut doc = before.parse::<toml_edit::DocumentMut>().unwrap();
        let mut allow = toml_edit::Array::new();
        allow.push("example.com");
        doc["network"]["allow_add"] = toml_edit::value(allow);
        let after = doc.to_string();
        other
            .policy_edit(&alice(), &name, &before, &after, Confirm::Yes)
            .unwrap();
        let active = other.policy(&name).unwrap().snapshot.policy;
        assert!(
            active.net.allow.contains(&"example.com".to_owned()),
            "mid-installer live edit applied"
        );
        assert!(
            !active.net.allow.contains(&"registry.npmjs.org".to_owned()),
            "mid-installer edit resolved without runtime destinations before runtime was recorded"
        );
        std::fs::write(home.join("installer-resume"), "").unwrap();
    });
    let err = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
        .unwrap_err();
    editor.join().unwrap();

    let Error::FailedAfter { error, done } = &err else {
        panic!("expected FailedAfter, got: {err}");
    };
    assert!(
        error
            .to_string()
            .contains("cannot remove the fresh-install record"),
        "{err}"
    );
    assert!(
        done.contains("recording openclaw as installed in sandbox home"),
        "{done}"
    );
    assert!(done.contains("runs the installer again"), "{done}");
    assert!(
        !done.contains("enclos policy apply"),
        "should not mention pending apply when no policy is pending: {done}"
    );
    assert!(
        !done.contains("enclos policy discard"),
        "should not mention pending discard when no policy is pending: {done}"
    );
    assert_eq!(lab.runtime(), Some(RuntimeKind::OpenClaw));
    assert!(lab.allows("example.com"));
    assert!(
        lab.allows("registry.npmjs.org"),
        "final resolve_with_runtime must restore OpenClaw destinations"
    );
    assert_eq!(
        std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
        "{}"
    );
}

/// A restart-requiring policy edit made while the installer runs becomes
/// pending without the runtime's destinations. Even when removing the
/// fresh-install record fails afterwards, final `resolve_with_runtime`
/// updates the pending policy to include the runtime's destinations, and the
/// recovery guidance tells the user to apply or discard the pending policy
/// before retrying (and that retrying runs the installer again).
#[test]
fn mid_installer_pending_policy_edit_is_reresolved_and_guides_recovery_on_marker_clear_failure() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
    std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
    let record = lab.engine.fresh_install_record(&lab.name);
    std::fs::create_dir(record.with_extension("new")).unwrap();
    std::fs::write(lab.home.join("installer-wait-for-policy-edit"), "").unwrap();

    let home = lab.home.clone();
    let layout = lab.engine.layout.clone();
    let name = lab.name.clone();
    let editor = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !home.join("installer-paused").exists() {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(30),
                "installer never paused"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let other = super::engine_on(
            vec![Box::new(FakeBackend::available(BackendKind::Seatbelt))],
            layout,
        );
        let before = other.layout.read_policy("home").unwrap();
        let after = format!("{before}\n[resources]\nopen_files = 64\n");
        other
            .policy_edit(&alice(), &name, &before, &after, Confirm::Ask)
            .unwrap();
        let (_, pending) = other
            .state
            .pending_policy(&name)
            .unwrap()
            .expect("restart-requiring edit during installer session must be pending");
        assert!(
            !pending
                .policy
                .net
                .allow
                .contains(&"registry.npmjs.org".to_owned()),
            "pending policy resolved without runtime destinations before runtime was recorded"
        );
        std::fs::write(home.join("installer-resume"), "").unwrap();
    });
    let err = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
        .unwrap_err();
    editor.join().unwrap();

    let Error::FailedAfter {
        error,
        done: done_msg,
    } = &err
    else {
        panic!("expected FailedAfter, got: {err}");
    };
    assert!(
        error
            .to_string()
            .contains("cannot remove the fresh-install record"),
        "{err}"
    );
    assert!(
        done_msg.contains("recording openclaw as installed in sandbox home"),
        "{done_msg}"
    );
    assert!(done_msg.contains("enclos policy apply home"), "{done_msg}");
    assert!(
        done_msg.contains("enclos policy discard home"),
        "{done_msg}"
    );
    assert!(done_msg.contains("runs the installer again"), "{done_msg}");
    assert!(
        done_msg.contains("enclos runtime install openclaw --sandbox home"),
        "{done_msg}"
    );

    assert_eq!(lab.runtime(), Some(RuntimeKind::OpenClaw));
    let (_, pending) = lab
        .engine
        .state
        .pending_policy(&lab.name)
        .unwrap()
        .expect("pending policy remains pending");
    assert!(
        pending
            .policy
            .net
            .allow
            .contains(&"registry.npmjs.org".to_owned()),
        "final resolve_with_runtime must include OpenClaw destinations in the pending policy"
    );

    // Fixing the marker-clear cause alone is not enough while policy is
    // pending: retry is rejected with PolicyPending.
    std::fs::remove_dir(record.with_extension("new")).unwrap();
    std::fs::remove_file(lab.home.join("installer-wait-for-policy-edit")).unwrap();
    let retry_blocked = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
        .unwrap_err();
    assert!(
        matches!(retry_blocked, Error::PolicyPending { .. }),
        "expected PolicyPending before applying/discarding, got: {retry_blocked}"
    );

    // Discarding the pending policy lets the retry run the installer again,
    // clear the record, and ask the version while preserving settings.
    lab.engine
        .policy_discard(&alice(), &lab.name, Confirm::Yes)
        .unwrap();
    let end = done(
        lab.engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.installed);
    assert!(end.version.is_some());
    assert!(!record.exists());
    assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);
    assert_eq!(
        std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
        "{}"
    );
}

/// When clearing the fresh-install record fails after recording the runtime
/// and checking pending policy status also errors, the error is not swallowed
/// as "no pending policy"; recovery guidance reports the check failure and
/// gives conditional apply/discard advice before retrying.
#[test]
fn marker_clear_failure_with_unreadable_pending_policy_gives_conditional_retry_guidance() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
    std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
    let record = lab.engine.fresh_install_record(&lab.name);
    std::fs::create_dir(record.with_extension("new")).unwrap();

    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.check_pending_policy = Some(Box::new(|_| {
        Err(Error::Session {
            what: "injected pending_policy read failure".into(),
        })
    }));
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    let Error::FailedAfter { error, done } = &err else {
        panic!("expected FailedAfter, got: {err}");
    };
    assert!(
        error
            .to_string()
            .contains("cannot remove the fresh-install record"),
        "{err}"
    );
    assert!(
        done.contains("recording openclaw as installed in sandbox home"),
        "{done}"
    );
    assert!(
        done.contains("injected pending_policy read failure"),
        "pending_policy error must not be swallowed: {done}"
    );
    assert!(
        done.contains("if a policy change is pending"),
        "must give conditional guidance when pending status cannot be read: {done}"
    );
    assert!(done.contains("enclos policy apply home"), "{done}");
    assert!(done.contains("enclos policy discard home"), "{done}");
    assert!(done.contains("runs the installer again"), "{done}");
    assert!(
        done.contains("enclos runtime install openclaw --sandbox home"),
        "{done}"
    );
    assert_eq!(lab.runtime(), Some(RuntimeKind::OpenClaw));
}

fn v2_fresh_install_record(
    lab: &Lab,
    kind: RuntimeKind,
    phase: crate::engine::runtime::FreshInstallPhase,
    prior_bytes: Option<Vec<u8>>,
) -> String {
    let instance_id = lab
        .engine
        .state
        .get(&lab.name)
        .unwrap()
        .unwrap()
        .instance_id;
    crate::engine::runtime::FreshInstallV2 {
        runtime: kind,
        instance_id,
        attempt_id: "attempt-fixture-1".to_owned(),
        phase,
        prior_bytes,
    }
    .format()
}

/// A legacy bare same-runtime marker (`openclaw\n`) lacks sandbox-instance and
/// started-attempt ownership: enclos never infers that an installer ran from a
/// marker alone and fails closed on both DryRun and Yes.
#[test]
fn legacy_unowned_same_runtime_marker_is_refused_fail_closed() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    std::fs::write(&record, "openclaw\n").unwrap();
    std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
    std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
    let before_policy = lab.engine.policy(&lab.name).unwrap().version.version;

    for confirm in [Confirm::DryRun, Confirm::Yes] {
        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, confirm)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("does not establish sandbox-instance and started-attempt ownership"),
            "{confirm:?}: {err}"
        );
    }
    assert_eq!(lab.runtime(), None);
    assert_eq!(
        lab.engine.policy(&lab.name).unwrap().version.version,
        before_policy
    );
    assert!(!lab.home.join("openclaw-calls").exists());
    assert_eq!(std::fs::read_to_string(&record).unwrap(), "openclaw\n");
}

/// Process interruption after Phase 1 (`prepared` record + temporary policy
/// saved) and before session start:
/// - DryRun does not treat `prepared` as fresh-install provenance;
/// - operator populates home with absent or explicit settings;
/// - retry recovers the `prepared` record and revokes temporary destinations,
///   then preserves both absent and explicit settings untouched.
#[test]
fn phase_interruption_after_prepare_recovers_temporary_policy_and_preserves_populated_home() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    for (config_json, expected_value) in [
        ("{}", None),
        (
            r#"{"browser":{"extensionRelay":{"allowLegacyAuth":true}}}"#,
            Some(serde_json::Value::Bool(true)),
        ),
    ] {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);

        // Simulate process interruption right after Phase 1 (`prepared` record
        // + temporary policy saved), before `start_session` runs.
        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        ops.after_prepare = Some(Box::new(|engine, name| {
            let text = std::fs::read_to_string(engine.fresh_install_record(name)).unwrap();
            assert!(text.contains("phase=prepared\n"), "{text}");
            assert!(
                engine
                    .state
                    .active_policy(name)
                    .unwrap()
                    .unwrap()
                    .1
                    .inputs
                    .adapter
                    .is_some(),
                "temporary runtime destinations are active right after prepare"
            );
            Err(Error::Session {
                what: "simulated process interruption after prepare".into(),
            })
        }));
        let err = lab
            .engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap_err();
        assert!(err.to_string().contains("simulated process interruption"));
        assert!(!lab.home.join("openclaw-calls").exists());
        assert!(
            std::fs::read_to_string(&record)
                .unwrap()
                .contains("phase=prepared\n")
        );
        assert!(lab.allows("registry.npmjs.org"));

        // Operator populates the home while no runtime is recorded.
        std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
        std::fs::write(lab.home.join(".openclaw/openclaw.json"), config_json).unwrap();

        // DryRun must not plan fresh-install defaults from a `prepared` record.
        let Planned::DryRun(plan) = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::DryRun)
            .unwrap()
        else {
            panic!("expected DryRun");
        };
        assert!(
            !plan
                .changes
                .iter()
                .any(|c| c.contains("initialize fresh openclaw defaults")),
            "prepared record must not bypass is_fresh_home in DryRun: {plan:?}"
        );

        // Retry recovers the `prepared` record and temporary policy, then sees
        // the operator-populated home as pre-existing and leaves settings untouched.
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(end.kept, None);
        assert!(!record.exists());
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), expected_value);
        assert_eq!(
            std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
            config_json
        );
    }
}

/// Process interruption after Phase 1 when `prepared` replaced a foreign prior
/// record (`hermes\n`): recovery restores the exact foreign bytes verbatim and
/// revokes temporary runtime destinations even if the subsequent attempt fails
/// before saving policy.
#[test]
fn phase_interruption_after_prepare_restores_foreign_prior_bytes_and_revokes_temp_destinations() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    let prior_bytes = b"hermes\n";
    std::fs::write(&record, prior_bytes).unwrap();

    // Simulate interruption right after Phase 1.
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.after_prepare = Some(Box::new(|_, _| {
        Err(Error::Session {
            what: "simulated interruption after prepare".into(),
        })
    }));
    let _ = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    assert!(lab.allows("registry.npmjs.org"));
    assert!(
        std::fs::read_to_string(&record)
            .unwrap()
            .contains("phase=prepared\n")
    );

    // Make the next attempt fail at `policy.toml` write so it never saves
    // OpenClaw's policy: recovery must already have revoked temporary
    // destinations and restored the exact foreign record bytes!
    let policy_file = lab.engine.layout.policy_file("home");
    std::fs::create_dir(policy_file.with_extension("toml.new")).unwrap();
    let err = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
        .unwrap_err();
    assert!(err.to_string().contains("policy.toml.new"), "{err}");
    assert!(
        !lab.allows("registry.npmjs.org"),
        "temporary runtime destinations must not remain indefinitely after recovery"
    );
    assert_eq!(
        std::fs::read(&record).unwrap(),
        prior_bytes,
        "foreign prior record exact bytes must be restored"
    );
}

/// Session-start failure before installer execution (pre-spawn hook failure and
/// post-rename directory sync failure during `prepared -> started` transition)
/// rolls back the record, restores any prior foreign bytes, revokes temporary
/// policy destinations, and lets a retry preserve an operator-populated home.
#[test]
fn session_start_failure_and_pre_spawn_sync_failure_roll_back_provenance_and_preserve_populated_home()
 {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());

    // Case 1: session-start fails before transitioning `prepared -> started`.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        ops.before_spawn = Some(Box::new(|_, _| {
            Err(Error::Session {
                what: "injected pre-spawn session start failure".into(),
            })
        }));
        let err = lab
            .engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("injected pre-spawn session start failure")
        );
        assert!(!lab.home.join("openclaw-calls").exists());
        assert!(!record.exists(), "prepared record must be rolled back");
        assert!(
            !lab.allows("registry.npmjs.org"),
            "temporary destinations must be revoked"
        );

        // Operator populates home with absent allowLegacyAuth; retry keeps it absent.
        std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
        std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);
        assert_eq!(
            std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
            "{}"
        );
    }

    // Case 2: post-rename directory sync fails during `prepared -> started`
    // transition right before `spawn_with`: installer never spawns, foreign
    // prior record bytes are restored verbatim, and temporary destinations are
    // revoked.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let prior_bytes = b"hermes\n";
        std::fs::write(&record, prior_bytes).unwrap();

        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        let mut sync_calls = 0usize;
        ops.sync_dir = Box::new(move |dir| {
            sync_calls += 1;
            // Call 1: Phase 1 `prepared` sync succeeds.
            // Call 2: Phase 2 `started` post-rename sync fails!
            // Call 3: Rollback restore sync succeeds.
            if sync_calls == 2 {
                Err(std::io::Error::other(
                    "injected pre-spawn started dir sync failure",
                ))
            } else {
                dir.sync_all()
            }
        });
        let err = lab
            .engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("injected pre-spawn started dir sync failure"),
            "{err}"
        );
        assert!(
            !lab.home.join("openclaw-calls").exists(),
            "installer must not spawn if durable started state failed"
        );
        assert!(!lab.allows("registry.npmjs.org"));
        assert_eq!(std::fs::read(&record).unwrap(), prior_bytes);
    }
}

/// Process interruption after the `started` record is durable and before the
/// installer is spawned: nothing ran, yet the record is on disk. The process
/// dies there (a panic unwinds past every undo, as a kill would skip them),
/// then the operator populates the home separately, with the setting absent
/// or explicit. `started` proves no ownership of those files:
/// - DryRun and the retry refuse it and ask for inspection, rather than
///   treat the populated home as the installer's and set fresh defaults;
/// - the record is kept byte for byte, with any prior foreign record it
///   replaced still inside it;
/// - the retry still revokes the temporary destinations the dead attempt left;
/// - once the operator removes the record, the install treats the files as
///   pre-existing and leaves the absent or explicit setting as it was.
#[test]
fn interruption_after_durable_started_before_spawn_refuses_populated_home() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let hermes: &[u8] = b"hermes\n";
    for (config_json, expected_value, prior) in [
        ("{}", None, None),
        (
            r#"{"browser":{"extensionRelay":{"allowLegacyAuth":true}}}"#,
            Some(serde_json::Value::Bool(true)),
            None,
        ),
        ("{}", None, Some(hermes)),
        (
            r#"{"browser":{"extensionRelay":{"allowLegacyAuth":false}}}"#,
            Some(serde_json::Value::Bool(false)),
            Some(hermes),
        ),
    ] {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        if let Some(prior) = prior {
            std::fs::write(&record, prior).unwrap();
        }

        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        ops.after_started = Some(Box::new(|engine, name| {
            let text = std::fs::read_to_string(engine.fresh_install_record(name)).unwrap();
            assert!(text.contains("phase=started\n"), "{text}");
            assert!(
                !engine.sandbox_home(name).join("openclaw-calls").exists(),
                "nothing was spawned yet"
            );
            panic!("simulated process death after durable started, before spawn");
        }));
        let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            lab.engine.install_runtime_with_ops(
                &alice(),
                &lab.name,
                &runtime,
                Confirm::Yes,
                &mut ops,
            )
        }));
        assert!(died.is_err(), "the attempt must die at the injected point");
        drop(ops);

        // As the dead process left it: `started` on disk, nothing ran,
        // temporary destinations still active.
        let left = std::fs::read(&record).unwrap();
        let left_text = String::from_utf8(left.clone()).unwrap();
        assert!(left_text.contains("phase=started\n"), "{left_text}");
        match prior {
            None => assert!(!left_text.contains("prior_hex="), "{left_text}"),
            Some(_) => assert!(
                left_text.contains("prior_hex=6865726d65730a\n"),
                "the started record keeps the prior record's exact bytes: {left_text}"
            ),
        }
        assert!(!lab.home.join("openclaw-calls").exists());
        assert!(lab.allows("registry.npmjs.org"));
        assert_eq!(lab.runtime(), None);

        // The operator populates the home separately.
        std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
        std::fs::write(lab.home.join(".openclaw/openclaw.json"), config_json).unwrap();

        for confirm in [Confirm::DryRun, Confirm::Yes] {
            let err = lab
                .engine
                .install_runtime_with(&alice(), &lab.name, &runtime, confirm)
                .unwrap_err();
            assert!(
                err.to_string().contains("never saw that installer succeed"),
                "{confirm:?}: {err}"
            );
            assert!(err.to_string().contains("enclos connect"), "{err}");
        }
        assert_eq!(
            std::fs::read(&record).unwrap(),
            left,
            "the refused record is kept exactly"
        );
        assert!(!record.with_extension("new").exists());
        assert!(!lab.home.join("openclaw-calls").exists(), "nothing ran");
        assert_eq!(lab.runtime(), None);
        assert!(
            !lab.allows("registry.npmjs.org"),
            "the retry revokes the dead attempt's temporary destinations"
        );
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), expected_value);
        assert_eq!(
            std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
            config_json
        );

        // After inspection the operator removes the record, as the message
        // says: the files are pre-existing and keep their setting.
        std::fs::remove_file(&record).unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(end.kept, None);
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), expected_value);
        assert_eq!(
            std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
            config_json
        );
        assert!(!record.exists());
    }
}

/// Every file and folder under `home`, with each file's bytes (a link's
/// target), so a test can show a home was left exactly as it was.
fn home_snapshot(home: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    let mut folders = vec![home.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).unwrap() {
            let path = entry.unwrap().path();
            let rel = path.strip_prefix(home).unwrap().to_path_buf();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(&path).unwrap();
                out.push((rel, Some(target.into_os_string().into_encoded_bytes())));
            } else if meta.is_dir() {
                out.push((rel, None));
                folders.push(path);
            } else {
                out.push((rel, Some(std::fs::read(&path).unwrap())));
            }
        }
    }
    out.sort();
    out
}

/// The backend's wrapper is spawned, but the installer never runs inside it
/// (here: the staged installer is gone by the time the wrapper execs it, so
/// the wrapper exits 127). A spawned wrapper is no proof that the installer
/// ran, so the attempt keeps its `started` record and says so. The operator
/// then populates the home separately, with the setting absent or explicit:
/// - DryRun and the retry refuse the record rather than treat the populated
///   home as the installer's and set fresh defaults;
/// - the home is left exactly as it was, and the record byte for byte, with
///   any prior foreign record it replaced still inside it;
/// - once the operator removes the record, the install treats the files as
///   pre-existing and leaves the absent or explicit setting as it was.
#[test]
fn wrapper_spawned_without_installer_running_refuses_independently_populated_home() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let hermes: &[u8] = b"hermes\n";
    for (config_json, expected_value, prior) in [
        ("{}", None, None),
        (
            r#"{"browser":{"extensionRelay":{"allowLegacyAuth":true}}}"#,
            Some(serde_json::Value::Bool(true)),
            None,
        ),
        ("{}", None, Some(hermes)),
        (
            r#"{"browser":{"extensionRelay":{"allowLegacyAuth":false}}}"#,
            Some(serde_json::Value::Bool(false)),
            Some(hermes),
        ),
    ] {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        if let Some(prior) = prior {
            std::fs::write(&record, prior).unwrap();
        }

        // Right before the wrapper is spawned, the staged installer goes:
        // the spawn succeeds, and the wrapper cannot run the installer.
        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        ops.after_started = Some(Box::new(|engine, name| {
            let installers = engine.layout.sandbox_installers(name.as_str());
            let mut removed = 0;
            for entry in std::fs::read_dir(&installers).unwrap() {
                let path = entry.unwrap().path();
                let file = path.file_name().unwrap().to_string_lossy().into_owned();
                if file.starts_with("openclaw-install-") && file.ends_with(".sh") {
                    std::fs::remove_file(&path).unwrap();
                    removed += 1;
                }
            }
            assert_eq!(removed, 1, "exactly one staged installer");
            Ok(())
        }));
        let end = done(
            lab.engine
                .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
                .unwrap(),
        );
        drop(ops);
        assert!(!end.installed);
        assert_ne!(end.end.exit, 0, "the wrapper ran and failed");
        assert!(
            !lab.home.join(".local/share/openclaw").exists(),
            "the installer never ran"
        );
        assert!(!lab.home.join(".openclaw").exists());
        assert!(!lab.home.join("openclaw-calls").exists());
        assert_eq!(lab.runtime(), None);
        assert!(!lab.allows("registry.npmjs.org"));
        let left = std::fs::read(&record).unwrap();

        // The operator populates the home separately.
        std::fs::create_dir_all(lab.home.join(".openclaw/agents")).unwrap();
        std::fs::write(lab.home.join(".openclaw/openclaw.json"), config_json).unwrap();
        let home_before = home_snapshot(&lab.home);

        for confirm in [Confirm::DryRun, Confirm::Yes] {
            let err = lab
                .engine
                .install_runtime_with(&alice(), &lab.name, &runtime, confirm)
                .unwrap_err();
            assert!(
                err.to_string().contains("never saw that installer succeed"),
                "{confirm:?}: {err}"
            );
            assert!(err.to_string().contains("enclos connect"), "{err}");
        }
        assert_eq!(
            home_snapshot(&lab.home),
            home_before,
            "the refused retry leaves the home exactly as it was"
        );
        assert_eq!(
            std::fs::read(&record).unwrap(),
            left,
            "the refused record is kept exactly"
        );
        assert!(!record.with_extension("new").exists());
        assert_eq!(lab.runtime(), None);
        assert!(!lab.allows("registry.npmjs.org"));
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), expected_value);

        // What the failed attempt left and said: its own `started` record,
        // holding the exact bytes of the record it replaced.
        assert_eq!(end.record_left.as_deref(), Some(record.as_path()));
        let note = end.record_left_note(&lab.name).unwrap();
        assert!(note.contains("cannot tell whether it ran"), "{note}");
        let left_text = String::from_utf8(left).unwrap();
        assert!(left_text.contains("phase=started\n"), "{left_text}");
        match prior {
            None => assert!(!left_text.contains("prior_hex="), "{left_text}"),
            Some(_) => assert!(
                left_text.contains("prior_hex=6865726d65730a\n"),
                "the started record keeps the prior record's exact bytes: {left_text}"
            ),
        }

        // After inspection the operator removes the record, as the message
        // says: the files are pre-existing and keep their setting.
        std::fs::remove_file(&record).unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(end.kept, None);
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), expected_value);
        assert_eq!(
            std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
            config_json
        );
        assert!(!record.exists());
    }
}

/// Leftover installer receipts in `home`, by file name.
fn installer_receipts(home: &Path) -> Vec<String> {
    let mut found: Vec<String> = std::fs::read_dir(home)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|file| file.starts_with(".enclos-installer-"))
        .collect();
    found.sort();
    found
}

/// The backend's wrapper exits 0, but the installer never ran inside it
/// (here: the wrapper runs something other than enclos's install script).
/// A zero exit is no proof that the installer ran, so the attempt must not
/// write `succeeded`: it keeps its `started` record, with any prior foreign
/// record's exact bytes inside it, sets no default and says so. The operator
/// then populates the home separately, with the setting absent or explicit:
/// - DryRun and the retry refuse the record and leave the home exactly as it
///   was;
/// - once the operator removes the record, the install treats the files as
///   pre-existing and leaves the absent or explicit setting as it was.
#[test]
fn zero_wrapper_exit_without_installer_running_establishes_no_provenance() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let hermes: &[u8] = b"hermes\n";
    for (config_json, expected_value, prior) in [
        ("{}", None, None),
        (
            r#"{"browser":{"extensionRelay":{"allowLegacyAuth":true}}}"#,
            Some(serde_json::Value::Bool(true)),
            None,
        ),
        ("{}", None, Some(hermes)),
        (
            r#"{"browser":{"extensionRelay":{"allowLegacyAuth":false}}}"#,
            Some(serde_json::Value::Bool(false)),
            Some(hermes),
        ),
    ] {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        if let Some(prior) = prior {
            std::fs::write(&record, prior).unwrap();
        }

        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        ops.installer_command = Some(Box::new(|_| {
            SandboxCommand::from_words(&["/bin/sh", "-c", "exit 0"])
        }));
        let err = lab
            .engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap_err();
        drop(ops);
        let said = err.to_string();
        assert!(
            said.contains("cannot tell whether the installer ran"),
            "{said}"
        );
        assert!(said.contains("Nothing was recorded as installed"), "{said}");
        assert!(
            said.contains("enclos kept the fresh-install record"),
            "{said}"
        );
        assert!(!lab.home.join(".local/share/openclaw").exists());
        assert!(!lab.home.join(".openclaw").exists());
        assert!(!lab.home.join("openclaw-calls").exists(), "no default ran");
        assert!(installer_receipts(&lab.home).is_empty());
        assert_eq!(lab.runtime(), None);
        assert!(!lab.allows("registry.npmjs.org"));
        let left = std::fs::read(&record).unwrap();
        let left_text = String::from_utf8(left.clone()).unwrap();
        assert!(left_text.contains("phase=started\n"), "{left_text}");
        match prior {
            None => assert!(!left_text.contains("prior_hex="), "{left_text}"),
            Some(_) => assert!(
                left_text.contains("prior_hex=6865726d65730a\n"),
                "the started record keeps the prior record's exact bytes: {left_text}"
            ),
        }

        // The operator populates the home separately.
        std::fs::create_dir_all(lab.home.join(".openclaw/agents")).unwrap();
        std::fs::write(lab.home.join(".openclaw/openclaw.json"), config_json).unwrap();
        let home_before = home_snapshot(&lab.home);
        for confirm in [Confirm::DryRun, Confirm::Yes] {
            let err = lab
                .engine
                .install_runtime_with(&alice(), &lab.name, &runtime, confirm)
                .unwrap_err();
            assert!(
                err.to_string().contains("never saw that installer succeed"),
                "{confirm:?}: {err}"
            );
        }
        assert_eq!(home_snapshot(&lab.home), home_before);
        assert_eq!(std::fs::read(&record).unwrap(), left);
        assert_eq!(lab.runtime(), None);
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), expected_value);

        std::fs::remove_file(&record).unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(end.kept, None);
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), expected_value);
        assert_eq!(
            std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
            config_json
        );
        assert!(!record.exists());
        assert!(installer_receipts(&lab.home).is_empty());
    }
}

/// A zero exit with a receipt file at the attempt's name that does not hold
/// the attempt's nonce (as something other than enclos's install script
/// would leave it) is no evidence either: `started` stays, nothing is
/// recorded, and the file is removed.
#[test]
fn zero_exit_with_a_receipt_lacking_the_attempts_nonce_establishes_no_provenance() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.installer_command = Some(Box::new(|command| {
        let shown = command.shown();
        let at = shown.find(".enclos-installer-").expect("a receipt");
        let file: String = shown[at..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
            .collect();
        SandboxCommand::new(vec![
            "/bin/sh".into(),
            "-c".into(),
            format!("printf 'forged\\n' > \"$HOME\"/{file}").into(),
        ])
    }));
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    drop(ops);
    let said = err.to_string();
    assert!(
        said.contains("does not hold what enclos gave the installer session"),
        "{said}"
    );
    assert!(
        said.contains("cannot tell whether the installer ran"),
        "{said}"
    );
    assert!(installer_receipts(&lab.home).is_empty());
    let left = std::fs::read_to_string(&record).unwrap();
    assert!(left.contains("phase=started\n"), "{left}");
    assert_eq!(lab.runtime(), None);
    assert!(!lab.allows("registry.npmjs.org"));
    assert!(!lab.home.join("openclaw-calls").exists());
}

/// Interrupted success: the installer ran and exited 0 and its receipt is in
/// the home, but enclos dies before it checks the receipt and publishes
/// `succeeded` (a panic here, which skips what a kill would skip; the
/// receipt is removed by no guard). Nothing shows whose files are in the
/// home now, so ownership is resolved conservatively:
/// - DryRun and the retry refuse the `started` record, keep it byte for byte
///   with any prior foreign record inside it, and leave the home, the
///   operator's absent or explicit setting and the leftover receipt as they
///   are;
/// - the refusal names the leftover receipt, which no later attempt reads;
/// - the retry still revokes the dead attempt's temporary destinations;
/// - once the operator removes the record, the install treats the files as
///   pre-existing and sets no default.
#[test]
fn interrupted_success_before_succeeded_is_refused_and_reports_the_leftover_receipt() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let hermes: &[u8] = b"hermes\n";
    for (config_json, expected_value, prior) in [
        ("{}", None, None),
        (
            r#"{"browser":{"extensionRelay":{"allowLegacyAuth":true}}}"#,
            Some(serde_json::Value::Bool(true)),
            Some(hermes),
        ),
    ] {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        if let Some(prior) = prior {
            std::fs::write(&record, prior).unwrap();
        }

        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        ops.after_installer_exit = Some(Box::new(|_, _| {
            panic!("simulated process death after the installer exited 0");
        }));
        let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            lab.engine.install_runtime_with_ops(
                &alice(),
                &lab.name,
                &runtime,
                Confirm::Yes,
                &mut ops,
            )
        }));
        assert!(died.is_err(), "the attempt must die at the injected point");
        drop(ops);

        // As the dead process left it: the installer ran, its receipt is
        // in the home, the record still says `started`.
        assert!(lab.home.join(".local/share/openclaw/bin/openclaw").exists());
        assert!(!lab.home.join("openclaw-calls").exists(), "no default ran");
        let receipts = installer_receipts(&lab.home);
        assert_eq!(receipts.len(), 1, "{receipts:?}");
        let left = std::fs::read(&record).unwrap();
        let left_text = String::from_utf8(left.clone()).unwrap();
        assert!(left_text.contains("phase=started\n"), "{left_text}");
        match prior {
            None => assert!(!left_text.contains("prior_hex="), "{left_text}"),
            Some(_) => assert!(
                left_text.contains("prior_hex=6865726d65730a\n"),
                "the started record keeps the prior record's exact bytes: {left_text}"
            ),
        }
        assert!(lab.allows("registry.npmjs.org"));

        // The operator populates the home separately.
        std::fs::create_dir_all(lab.home.join(".openclaw/agents")).unwrap();
        std::fs::write(lab.home.join(".openclaw/openclaw.json"), config_json).unwrap();
        let home_before = home_snapshot(&lab.home);
        for confirm in [Confirm::DryRun, Confirm::Yes] {
            let err = lab
                .engine
                .install_runtime_with(&alice(), &lab.name, &runtime, confirm)
                .unwrap_err();
            let said = err.to_string();
            assert!(
                said.contains("never saw that installer succeed"),
                "{confirm:?}: {said}"
            );
            assert!(said.contains(&receipts[0]), "{confirm:?}: {said}");
        }
        assert_eq!(home_snapshot(&lab.home), home_before);
        assert_eq!(std::fs::read(&record).unwrap(), left);
        assert_eq!(lab.runtime(), None);
        assert!(!lab.allows("registry.npmjs.org"));
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), expected_value);

        // After inspection the operator removes the record and the receipt.
        std::fs::remove_file(&record).unwrap();
        std::fs::remove_file(lab.home.join(&receipts[0])).unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(end.kept, None);
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), expected_value);
        assert_eq!(
            std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
            config_json
        );
        assert!(!record.exists());
        assert!(installer_receipts(&lab.home).is_empty());
    }
}

/// If the `succeeded` record cannot be published after the installer exited
/// 0, the install stops before any fresh-install default, `started` stays,
/// and the retry refuses it instead of treating the populated home as the
/// installer's. (A live attempt that did publish `succeeded` and then sets
/// the default is covered by the fresh-install tests above.)
#[test]
fn succeeded_record_is_published_after_installer_exit_0_and_its_failure_leaves_started() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());

    // The `succeeded` rename fails: the third rename onto the record (after
    // `prepared` and `started`).
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    let record_path = record.clone();
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    let mut onto_record = 0usize;
    ops.rename_file = Box::new(move |from, to| {
        if to == record_path {
            onto_record += 1;
            if onto_record == 3 {
                return Err(std::io::Error::other("injected succeeded rename failure"));
            }
        }
        std::fs::rename(from, to)
    });
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    drop(ops);
    assert!(
        err.to_string()
            .contains("injected succeeded rename failure"),
        "{err}"
    );
    assert!(
        err.to_string()
            .contains("Nothing was recorded as installed"),
        "{err}"
    );
    assert!(
        err.to_string()
            .contains("enclos kept the fresh-install record"),
        "{err}"
    );
    assert!(
        lab.home.join(".local/share/openclaw/bin/openclaw").exists(),
        "the installer ran"
    );
    assert!(
        !lab.home.join("openclaw-calls").exists(),
        "no fresh-install default ran"
    );
    let left = std::fs::read(&record).unwrap();
    assert!(
        String::from_utf8_lossy(&left).contains("phase=started\n"),
        "{}",
        String::from_utf8_lossy(&left)
    );
    assert!(!record.with_extension("new").exists());
    assert_eq!(lab.runtime(), None);
    assert!(!lab.allows("registry.npmjs.org"));

    std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
    std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
    let err = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
        .unwrap_err();
    assert!(
        err.to_string().contains("never saw that installer succeed"),
        "{err}"
    );
    assert_eq!(std::fs::read(&record).unwrap(), left);
    assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);
}

/// Overlapping runtime install and concurrent sandbox removal fail closed while
/// an install holds the per-sandbox install lock.
#[test]
fn overlapping_install_and_concurrent_remove_fail_closed() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let runtime_for_overlap = TestOpenClaw::new(lab._dir.path());

    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.after_prepare = Some(Box::new(move |engine, name| {
        // A second overlapping install on the same sandbox fails closed.
        let overlap_err = engine
            .install_runtime_with(&alice(), name, &runtime_for_overlap, Confirm::Yes)
            .unwrap_err();
        assert!(
            overlap_err
                .to_string()
                .contains("another runtime install is already in progress"),
            "expected overlap refusal, got: {overlap_err}"
        );

        // Concurrent sandbox removal also fails closed while install holds lock.
        let rm_err = engine
            .remove_sandbox(&alice(), name, true, Confirm::Yes)
            .unwrap_err();
        assert!(
            rm_err
                .to_string()
                .contains("has a runtime install in progress"),
            "expected remove refusal during install, got: {rm_err}"
        );
        Ok(())
    }));

    let end = done(
        lab.engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap(),
    );
    assert!(end.installed);
    assert_eq!(lab.runtime(), Some(RuntimeKind::OpenClaw));
}

/// Removing a sandbox with `--keep-data` clears stale provenance, and a
/// recreated sandbox receives a fresh `instance_id` so:
/// 1. Normal `rm --keep-data` + recreate treats kept home files as pre-existing
///    (preserving both absent and explicit settings).
/// 2. If a crash leaves an old instance's `phase=succeeded` record on disk, the
///    recreated sandbox refuses it fail-closed rather than inheriting it.
#[test]
fn remove_keep_data_and_recreate_scopes_provenance_to_sandbox_instance() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());

    // Case 1: Normal `rm --keep-data` after a failed fresh install clears the
    // old instance's provenance; recreating and installing preserves kept files.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let old_instance = lab
            .engine
            .state
            .get(&lab.name)
            .unwrap()
            .unwrap()
            .instance_id;

        std::fs::write(lab.home.join("installer-creates-config-then-fails"), "").unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(!end.installed);
        assert!(record.exists());
        std::fs::remove_file(lab.home.join("installer-creates-config-then-fails")).unwrap();

        // Stop the sandbox (its proxy started during install), remove with
        // --keep-data, and recreate with the same name.
        lab.engine
            .stop_sandbox(&alice(), &lab.name, Confirm::Yes)
            .unwrap();
        lab.engine
            .remove_sandbox(&alice(), &lab.name, true, Confirm::Yes)
            .unwrap();
        assert!(
            !record.exists(),
            "rm --keep-data must clear old instance provenance"
        );
        let spec = crate::engine::sandbox::SandboxSpec {
            name: lab.name.clone(),
            backend: crate::model::sandbox::BackendKind::Seatbelt,
            template: "assistant".parse().unwrap(),
        };
        lab.engine
            .create_sandbox(&alice(), spec, Confirm::Yes)
            .unwrap();
        let new_instance = lab
            .engine
            .state
            .get(&lab.name)
            .unwrap()
            .unwrap()
            .instance_id;
        assert_ne!(old_instance, new_instance);

        // Installing OpenClaw in the recreated sandbox treats kept openclaw.json
        // as pre-existing (absent allowLegacyAuth remains untouched).
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);
    }

    // Case 2: Simulated crash during `rm --keep-data` leaves old instance's
    // `phase=succeeded` record on disk: recreated sandbox refuses it fail-closed.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let old_started = v2_fresh_install_record(
            &lab,
            RuntimeKind::OpenClaw,
            crate::engine::runtime::FreshInstallPhase::Succeeded,
            None,
        );
        std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
        std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();

        lab.engine
            .remove_sandbox(&alice(), &lab.name, true, Confirm::Yes)
            .unwrap();
        // Put the old instance's started record back as if `rm` crashed before clearing it.
        std::fs::write(&record, &old_started).unwrap();

        let spec = crate::engine::sandbox::SandboxSpec {
            name: lab.name.clone(),
            backend: crate::model::sandbox::BackendKind::Seatbelt,
            template: "assistant".parse().unwrap(),
        };
        lab.engine
            .create_sandbox(&alice(), spec, Confirm::Yes)
            .unwrap();

        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("belongs to another sandbox instance"),
            "expected foreign-instance refusal, got: {err}"
        );
        assert_eq!(lab.runtime(), None);
        assert!(!lab.home.join("openclaw-calls").exists());
    }
}

/// If a sandbox is recreated as a new instance between install phases, the
/// in-flight install fails closed and does not attach its runtime record to
/// the new instance.
#[test]
fn sandbox_recreated_between_phases_cannot_receive_inflight_install_state() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());

    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.after_installer = Some(Box::new(|engine, name| {
        // Simulate sandbox recreation with a new instance_id before Phase 5.
        let lock = engine.state.lock().unwrap();
        let mut rec = engine.state.get(name).unwrap().unwrap();
        rec.instance_id = "recreated-instance-id".to_owned();
        engine.state.put(&lock, &rec).unwrap();
        Ok(())
    }));

    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("recreated as a different instance"),
        "expected instance mismatch refusal, got: {err}"
    );
    assert_eq!(
        lab.runtime(),
        None,
        "in-flight install must not record runtime on recreated instance"
    );
}

/// Builds a valid `openclaw-data-v1` archive staged in `lab`'s installers folder
/// so `Engine::import_agent_data` exercises the real `transfer.py` restore path.
fn stage_valid_openclaw_export(lab: &Lab, agent: &str) -> crate::engine::import::Archive {
    stage_openclaw_export(lab, agent, "{}")
}

/// [`stage_valid_openclaw_export`] with the export's `shared_config`.
fn stage_openclaw_export(
    lab: &Lab,
    agent: &str,
    shared_config: &str,
) -> crate::engine::import::Archive {
    let installers = lab.engine.layout.sandbox_installers(lab.name.as_str());
    std::fs::create_dir_all(&installers).unwrap();
    let staged = installers.join(format!("agent-{agent}.test.data"));
    let script = r#"
import hashlib, json, sqlite3, sys, tarfile, tempfile
from pathlib import Path

home = Path(sys.argv[1]).resolve()
agent = sys.argv[2]
out = Path(sys.argv[3])
shared_config = json.loads(sys.argv[4])

with tempfile.TemporaryDirectory() as tmp:
    data = Path(tmp) / "data"
    snap = data / "snapshot" / "snap-1"
    snap.mkdir(parents=True)
    (snap / "manifest.json").write_text(json.dumps({
        "database": {"role": "agent", "agentId": agent}
    }))
    with sqlite3.connect(snap / "database.sqlite") as db:
        db.execute("create table session_nodes(entry_json text)")
        db.execute("insert into session_nodes values (?)", (json.dumps({"status": "done"}),))
    ws = data / "workspace"
    ws.mkdir()
    (ws / "README.txt").write_text("imported workspace\n")
    (data / "agent").mkdir()
    manifest = {
        "format": "openclaw-data-v1",
        "version": "2026.11.5",
        "home": str(home),
        "agent": agent,
        "snapshot": "snap-1",
        "workspace": f"workspaces/{agent}",
        "agent_config": {},
        "shared_config": shared_config,
        "plugins": [],
        "routes": {},
        "sharedAuth": {"profiles": {}},
        "localAuth": {"profiles": {}},
        "bindings": [],
        "legacy_bindings": [],
        "host_reference": {},
    }
    (data / "manifest.json").write_text(json.dumps(manifest))
    with tarfile.open(out, "w:gz") as tar:
        for p in sorted(data.rglob("*")):
            tar.add(p, arcname=str(p.relative_to(data)), recursive=False)
print(hashlib.sha256(out.read_bytes()).hexdigest())
"#;
    let output = std::process::Command::new("python3")
        .args(["-c", script])
        .arg(&lab.home)
        .arg(agent)
        .arg(&staged)
        .arg(shared_config)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "failed to build openclaw-data-v1 fixture: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let sha256 = String::from_utf8(output.stdout).unwrap().trim().to_owned();
    crate::engine::import::Archive {
        path: staged,
        sha256,
    }
}

#[test]
fn openclaw_import_preserves_explicit_true_override_and_existing_state() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());

    // 1. Fresh sandbox with explicit operator override to `true`: an actual
    // successful engine import of `openclaw-data-v1` must succeed and preserve
    // `browser.extensionRelay.allowLegacyAuth == true`.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        assert!(
            done(
                lab.engine
                    .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                    .unwrap()
            )
            .installed
        );
        done(
            lab.engine
                .add_agent(&alice(), &lab.name, "main".parse().unwrap(), Confirm::Yes)
                .unwrap(),
        );
        let setting: crate::engine::configure::Setting =
            "browser.extensionRelay.allowLegacyAuth=true"
                .parse()
                .unwrap();
        done(
            lab.engine
                .configure_agent(
                    &alice(),
                    &lab.name,
                    Some(&"main".parse().unwrap()),
                    None,
                    &[setting],
                    Confirm::Yes,
                )
                .unwrap(),
        );
        assert_eq!(
            read_openclaw_allow_legacy_auth(&lab.home),
            Some(serde_json::Value::Bool(true))
        );

        let archive = stage_valid_openclaw_export(&lab, "imported");
        let added = done(
            lab.engine
                .import_agent_data(
                    &alice(),
                    &lab.name,
                    "imported".parse().unwrap(),
                    crate::engine::import::ImportArchive::Staged(archive),
                    Some(("openclaw-data-v1", "{}")),
                    Confirm::Yes,
                )
                .unwrap(),
        );
        assert_eq!(added.agent.name.as_str(), "imported");
        assert!(matches!(
            added.how,
            crate::engine::agents::Added::Imported { .. }
        ));
        assert!(
            lab.engine
                .agents(&lab.name)
                .unwrap()
                .iter()
                .any(|a| a.name.as_str() == "imported")
        );
        assert_eq!(
            read_openclaw_allow_legacy_auth(&lab.home),
            Some(serde_json::Value::Bool(true)),
            "successful import must preserve explicit true override"
        );
        assert_restored(&lab, "imported");
    }

    // 2. Pre-existing sandbox with absent `allowLegacyAuth` and existing settings:
    // install, successful create, and successful import must all preserve both
    // the absent key and existing settings.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        std::fs::create_dir_all(lab.home.join(".openclaw")).unwrap();
        std::fs::write(
            lab.home.join(".openclaw/openclaw.json"),
            r#"{"gateway":{"mode":"local"}}"#,
        )
        .unwrap();
        assert!(
            done(
                lab.engine
                    .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                    .unwrap()
            )
            .installed
        );
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);

        let scout = done(
            lab.engine
                .add_agent(&alice(), &lab.name, "scout".parse().unwrap(), Confirm::Yes)
                .unwrap(),
        );
        assert!(matches!(
            scout.how,
            crate::engine::agents::Added::Created(_)
        ));
        assert_eq!(read_openclaw_allow_legacy_auth(&lab.home), None);

        let archive = stage_valid_openclaw_export(&lab, "imported");
        let imported = done(
            lab.engine
                .import_agent_data(
                    &alice(),
                    &lab.name,
                    "imported".parse().unwrap(),
                    crate::engine::import::ImportArchive::Staged(archive),
                    Some(("openclaw-data-v1", "{}")),
                    Confirm::Yes,
                )
                .unwrap(),
        );
        assert_eq!(imported.agent.name.as_str(), "imported");
        assert!(matches!(
            imported.how,
            crate::engine::agents::Added::Imported { .. }
        ));
        assert_eq!(
            read_openclaw_allow_legacy_auth(&lab.home),
            None,
            "successful create and import in a pre-existing sandbox must keep absent key absent"
        );
        let cfg: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            cfg.pointer("/gateway/mode"),
            Some(&serde_json::Value::String("local".into())),
            "existing gateway settings must be preserved across install, create, and import"
        );
        assert_restored(&lab, "imported");
    }
}

/// What a successful `openclaw-data-v1` restore leaves, so that an import
/// test cannot pass on an import that did nothing: the agent in OpenClaw's
/// roster through its config patch, its database and workspace restored, and
/// no write of the legacy relay setting.
fn assert_restored(lab: &Lab, agent: &str) {
    let cfg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
    )
    .unwrap();
    assert!(
        cfg.pointer(&format!("/agents/entries/{agent}")).is_some(),
        "{cfg}"
    );
    assert!(
        lab.home
            .join(format!(
                ".openclaw/agents/{agent}/agent/openclaw-agent.sqlite"
            ))
            .is_file()
    );
    assert_eq!(
        std::fs::read_to_string(lab.home.join(format!("workspaces/{agent}/README.txt"))).unwrap(),
        "imported workspace\n"
    );
    let calls = std::fs::read_to_string(lab.home.join("openclaw-calls")).unwrap();
    assert!(calls.lines().any(|l| l.starts_with("config patch --file")));
    assert!(
        !calls
            .lines()
            .skip_while(|l| !l.starts_with("backup sqlite verify"))
            .any(|l| l.contains("extensionRelay")),
        "the import wrote the legacy relay setting: {calls}"
    );
}

/// A fresh sandbox keeps its default through an import, and an export that
/// carries a `browser` section of its own is refused as host-owned
/// configuration, recording nothing and changing nothing.
#[test]
fn openclaw_import_keeps_the_fresh_default_and_refuses_an_export_carrying_browser_settings() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    assert!(
        done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap()
        )
        .installed
    );
    done(
        lab.engine
            .add_agent(&alice(), &lab.name, "main".parse().unwrap(), Confirm::Yes)
            .unwrap(),
    );
    let import = |agent: &str, archive| {
        lab.engine.import_agent_data(
            &alice(),
            &lab.name,
            agent.parse().unwrap(),
            crate::engine::import::ImportArchive::Staged(archive),
            Some(("openclaw-data-v1", "{}")),
            Confirm::Yes,
        )
    };

    let archive = stage_openclaw_export(
        &lab,
        "carried",
        r#"{"browser":{"extensionRelay":{"allowLegacyAuth":true}}}"#,
    );
    let before = std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap();
    let err = import("carried", archive).unwrap_err();
    assert!(
        err.to_string().contains("could not import agent carried"),
        "{err}"
    );
    assert!(
        !lab.engine
            .agents(&lab.name)
            .unwrap()
            .iter()
            .any(|a| a.name.as_str() == "carried")
    );
    assert_eq!(
        std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
        before
    );

    let added = done(import("imported", stage_valid_openclaw_export(&lab, "imported")).unwrap());
    assert!(matches!(
        added.how,
        crate::engine::agents::Added::Imported { .. }
    ));
    assert_restored(&lab, "imported");
    assert_eq!(
        read_openclaw_allow_legacy_auth(&lab.home),
        Some(serde_json::Value::Bool(false))
    );
}
