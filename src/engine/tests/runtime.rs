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
    // The hint names the command and every runtime this enclos knows.
    assert!(
        err.to_string()
            .contains("enclos runtime install <runtime> --sandbox home"),
        "{err}"
    );
    for kind in RuntimeKind::ALL {
        assert!(err.to_string().contains(kind.as_str()), "{err}");
    }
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
    // A first install: the runtime's destinations come once it is recorded,
    // and the installer runs under the policy as it is, which the plan says
    // with what it does not allow.
    assert!(
        plan.contains("once hermes is recorded as installed, allow the 14 destinations it needs"),
        "{plan}"
    );
    assert!(
        plan.contains("run the installer in sandbox home under its policy v1 as it is"),
        "{plan}"
    );
    assert!(
        plan.contains("enclos allows no destination for an installer alone"),
        "{plan}"
    );
    assert!(plan.contains("chatgpt.com"), "{plan}");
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
    // The destinations never came: no version for the installer.
    let history = lab.engine.state.policy_history(&lab.name).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(end.policy, 1);
    let audit = lab.audit();
    assert!(audit.contains("runtime install failed"), "{audit}");
    assert!(!audit.contains("runtime installed"), "{audit}");
    assert_eq!(
        lab.summary("runtime install failed"),
        "the installer exited with 3; policy v1 in force, with nothing this install allowed for hermes"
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
    // The install's own shell, which runs the installer as its child to
    // write the receipt after it, ended on TERM; the installer beneath it
    // ignored TERM and is stopped with what it started, below.
    assert_eq!(end.end.signal, Some(15), "{end:?}");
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
            "the installer did not finish within 3 seconds and was stopped; policy v{} in force, with nothing this install allowed for hermes",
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

/// The app channel (ADR 0042): refused, with nothing run or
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
/// used (ADR 0067): `runtime configure` claims it in the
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
    // import claims a new Home for it (ADR 0067).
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
             ('old', 'cli', 'gpt', 'Old', 1, 1, 1, 9, 9, 9, 'included', 0.0);
         with recursive hours(n) as (
             values (1) union all select n + 1 from hours where n < 1001
         ), models(name) as (values ('aux-a'), ('aux-b'))
         insert into sessions
         select name || n, 'cli', name, null, 4102444800 + n * 3600,
                4102444800 + n * 3600, 1, 10, 0, 0, 'included', 0.0
         from hours cross join models;",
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
    assert_eq!(records.models.len(), 3);
    let model = records
        .models
        .iter()
        .find(|model| model.model.as_deref() == Some("gpt"))
        .unwrap();
    // The old chat is outside the window, and a count the table does not
    // keep is not provided, never 0.
    assert_eq!(model.chats, 1);
    assert_eq!(model.calls, Some(26));
    assert_eq!(model.tokens.input, Some(83087));
    assert_eq!(model.tokens.cache_read, Some(762752));
    assert_eq!(model.tokens.cache_write, None);
    assert_eq!(model.cost.kind, crate::engine::CostKind::Included);
    assert_eq!(records.top[0].title.as_deref(), Some("Weather"));
    let hours = records.hours.as_ref().unwrap();
    assert_eq!(hours.len(), 2000);
    let combined = &hours[1];
    assert_eq!(combined.at, 4_102_444_800 + 3600);
    assert_eq!(combined.folded_from, Some(combined.at));
    assert_eq!(combined.model, None);
    assert_eq!(combined.calls, Some(2));
    assert_eq!(combined.tokens.input, Some(20));
    assert_eq!(
        hours.iter().filter(|row| row.folded_from.is_some()).count(),
        3
    );
    assert_eq!(hours.iter().filter_map(|row| row.calls).sum::<u64>(), 2028);
    assert_eq!(
        hours.iter().filter_map(|row| row.tokens.input).sum::<u64>(),
        103_107
    );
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
if [ -f "$HOME/installer-copies-config" ]; then
    if [ -e "$HOME/.openclaw/openclaw.json" ]; then
        cp "$HOME/.openclaw/openclaw.json" "$HOME/config-seen-by-installer"
    else
        : > "$HOME/config-absent-for-installer"
    fi
fi
if [ -f "$HOME/installer-writes-config-without-default" ]; then
    mkdir -p "$HOME/.openclaw"
    printf '{"gateway":{"mode":"local"}}' > "$HOME/.openclaw/openclaw.json"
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
    if (home / "openclaw-config-writes-empty-leaves-child-then-fails").exists():
        save_cfg({})
        if os.fork() == 0:
            import time
            time.sleep(2)
            os._exit(0)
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
    fn fresh_settings(&self) -> Option<crate::runtime::FreshSettings> {
        crate::runtime::openclaw::OpenClaw.fresh_settings()
    }
    fn fresh_defaults(
        &self,
        home: &Path,
    ) -> std::result::Result<crate::runtime::FreshDefaults, Unreadable> {
        crate::runtime::openclaw::OpenClaw.fresh_defaults(home)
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
    let before = lab.engine.policy(&lab.name).unwrap();
    let toml = lab.engine.layout.read_policy("home").unwrap();
    let history = lab.engine.state.policy_history(&lab.name).unwrap().len();

    // The record's file cannot be written.
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.fresh_step = Some(Box::new(|at, _| match at {
        crate::engine::runtime::FreshStep::RecordIntent => {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        }
        _ => Ok(()),
    }));
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    drop(ops);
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

    assert!(
        !lab.home.join(".openclaw").exists(),
        "nothing was created in the home"
    );
    let entries = lab.engine.audit(None).unwrap();
    let install = entries
        .iter()
        .rfind(|e| e.intent.command == "runtime fresh settings")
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

/// The settings are created before the policy is saved. A policy that
/// cannot be saved leaves them, with the `created` record, and says so; the
/// retry creates nothing, runs the installer, and leaves the file as it is.
#[test]
fn a_policy_that_cannot_be_saved_keeps_the_settings_created_before_it() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    // `policy.toml` cannot be replaced.
    let policy_file = lab.engine.layout.policy_file("home");
    std::fs::create_dir(policy_file.with_extension("toml.new")).unwrap();
    let before = lab.engine.policy(&lab.name).unwrap().version.version;

    let err = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("policy.toml.new"), "{said}");
    assert!(
        said.contains(&format!(
            "with the fresh-install record {} that says enclos created them",
            record.display()
        )),
        "{said}"
    );
    assert_eq!(
        lab.engine.policy(&lab.name).unwrap().version.version,
        before
    );
    assert_eq!(lab.runtime(), None);
    assert!(!lab.home.join("openclaw-calls").exists(), "nothing ran");
    assert!(!record.with_extension("new").exists());
    assert!(
        std::fs::read_to_string(&record)
            .unwrap()
            .ends_with("phase=created\n")
    );
    let created = std::fs::read(lab.home.join(".openclaw/openclaw.json")).unwrap();

    std::fs::remove_dir(policy_file.with_extension("toml.new")).unwrap();
    std::fs::write(lab.home.join("installer-copies-config"), "").unwrap();
    let end = done(
        lab.engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.installed);
    assert_eq!(
        std::fs::read(lab.home.join("config-seen-by-installer")).unwrap(),
        created
    );
    assert_eq!(
        std::fs::read(lab.home.join(".openclaw/openclaw.json")).unwrap(),
        created
    );
    assert!(!record.exists());
}

/// Ops whose removal of a fresh-install record taken aside fails, as a
/// folder that refuses the unlink would: the record is put back.
fn record_removal_fails() -> crate::engine::runtime::FreshInstallOps {
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.unlink = Box::new(|dir, name| match name.ends_with(".removing") {
        true => Err(std::io::Error::other("injected record removal failure")),
        false => rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty()).map_err(Into::into),
    });
    ops
}

/// The `fresh-install-init.*` entries beside the record in `lab`'s
/// sandbox folder.
fn record_leftovers(lab: &Lab) -> Vec<String> {
    let mut left: Vec<String> = std::fs::read_dir(lab.engine.layout.sandbox_dir("home"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("fresh-install-init."))
        .collect();
    left.sort();
    left
}

/// The installer succeeded and the runtime is recorded, then the
/// fresh-install record cannot be removed: the install fails saying what it
/// did and how to recover, its policy is resolved with the runtime's
/// destinations, the settings enclos created stay as they are, and the
/// record is put back as it was, nothing left beside it.
#[test]
fn a_fresh_install_record_that_cannot_be_removed_fails_after_recording_the_runtime() {
    use crate::model::audit::AuditResult;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    let before = lab.engine.policy(&lab.name).unwrap().version.version;

    let mut ops = record_removal_fails();
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    drop(ops);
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

    assert!(
        error
            .to_string()
            .contains("injected record removal failure")
    );
    assert_eq!(lab.runtime(), Some(RuntimeKind::OpenClaw));
    assert!(lab.engine.policy(&lab.name).unwrap().version.version > before);
    assert!(lab.allows("registry.npmjs.org"));
    assert_eq!(
        read_openclaw_allow_legacy_auth(&lab.home),
        Some(serde_json::Value::Bool(false))
    );
    let kept = std::fs::read_to_string(&record).unwrap();
    assert!(kept.ends_with("phase=created\n"), "{kept}");
    assert!(
        record_leftovers(&lab).is_empty(),
        "{:?}",
        record_leftovers(&lab)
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

    // The reinstall the error advises runs the installer again, writes
    // nothing into the settings, and removes that record, this instance's
    // and OpenClaw's own.
    let config = std::fs::read(lab.home.join(".openclaw/openclaw.json")).unwrap();
    let end = super::done(
        lab.engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.installed);
    assert!(!record.exists());
    assert!(record_leftovers(&lab).is_empty());
    assert_eq!(
        std::fs::read(lab.home.join(".openclaw/openclaw.json")).unwrap(),
        config
    );
}

/// A reinstall never removes a fresh-install record it did not read as its
/// own: one of another instance, another runtime, an `intent`, or anything
/// enclos does not write, left in the sandbox's folder, stays byte for byte.
#[test]
fn a_reinstall_keeps_a_record_that_is_not_its_own() {
    use crate::engine::runtime::{FreshInstallPhase, FreshInstallRecord};
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    assert!(
        done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap()
        )
        .installed
    );
    let foreign = [
        "openclaw\n".to_owned(),
        FreshInstallRecord {
            runtime: RuntimeKind::OpenClaw,
            instance_id: "another-instance".into(),
            attempt_id: "a".into(),
            phase: FreshInstallPhase::Created,
        }
        .format(),
        fresh_record(&lab, RuntimeKind::Hermes, FreshInstallPhase::Created),
        fresh_record(&lab, RuntimeKind::OpenClaw, FreshInstallPhase::Intent),
    ];
    for bytes in foreign {
        std::fs::write(&record, &bytes).unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(std::fs::read_to_string(&record).unwrap(), bytes);
        assert!(record_leftovers(&lab).is_empty());
    }
    // A link at the record's name is not followed, and stays.
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("target");
    std::fs::write(
        &target,
        fresh_record(&lab, RuntimeKind::OpenClaw, FreshInstallPhase::Created),
    )
    .unwrap();
    std::fs::remove_file(&record).unwrap();
    std::os::unix::fs::symlink(&target, &record).unwrap();
    assert!(
        done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap()
        )
        .installed
    );
    assert!(record.is_symlink());
    assert!(target.exists());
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
    // Keep listening off so a live network edit during the install does not
    // differ in `listen` (which would require a restart / pending policy).
    let init_policy = lab.engine.layout.read_policy("home").unwrap();
    let mut init_doc = init_policy.parse::<toml_edit::DocumentMut>().unwrap();
    init_doc["network"]["listen"] = toml_edit::value(false);
    let init_after = init_doc.to_string();
    lab.engine
        .policy_edit(&alice(), &lab.name, &init_policy, &init_after, Confirm::Yes)
        .unwrap();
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
    let mut ops = record_removal_fails();
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    drop(ops);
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
        read_openclaw_allow_legacy_auth(&lab.home),
        Some(serde_json::Value::Bool(false))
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
    let record = lab.engine.fresh_install_record(&lab.name);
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
    let mut ops = record_removal_fails();
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    drop(ops);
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
    let created = std::fs::read(lab.home.join(".openclaw/openclaw.json")).unwrap();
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
    assert_eq!(
        std::fs::read(lab.home.join(".openclaw/openclaw.json")).unwrap(),
        created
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

    let mut ops = record_removal_fails();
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

/// The installer fails after enclos created the settings: they stay, with
/// the `created` record, which the failed end names. A person then changes
/// them on the host (removing the default, setting it `true`, or replacing
/// the file with the same bytes): the retry creates nothing, runs the
/// installer again, leaves the file byte for byte as the person left it, and
/// says what the default is now; no OpenClaw command writes it.
#[test]
fn a_failed_installer_keeps_the_created_settings_and_the_retry_writes_nothing_into_them() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    for (person, said) in [
        (
            Some(r#"{"gateway":{"mode":"local"}}"#),
            Some("browser.extensionRelay.allowLegacyAuth is not set"),
        ),
        (
            Some(r#"{"browser":{"extensionRelay":{"allowLegacyAuth":true}}}"#),
            Some("browser.extensionRelay.allowLegacyAuth is true"),
        ),
        (None, None),
    ] {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let config = lab.home.join(".openclaw/openclaw.json");
        std::fs::write(lab.home.join("installer-creates-config-then-fails"), "").unwrap();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(!end.installed);
        assert_eq!(end.record_left.as_deref(), Some(record.as_path()));
        let note = end.record_left_note(&lab.name).unwrap();
        assert!(
            note.contains("runs the installer again without creating or changing them"),
            "{note}"
        );
        assert_eq!(lab.runtime(), None);
        assert!(!lab.allows("registry.npmjs.org"));
        let left = std::fs::read_to_string(&record).unwrap();
        assert!(left.ends_with("phase=created\n"), "{left}");
        std::fs::remove_file(lab.home.join("installer-creates-config-then-fails")).unwrap();

        // The person's own bytes, or the very bytes enclos wrote written
        // again by the person: enclos cannot tell these apart, and needs not.
        let bytes = match person {
            Some(text) => text.to_owned(),
            None => crate::runtime::openclaw::OpenClaw
                .fresh_settings()
                .unwrap()
                .contents
                .to_owned(),
        };
        std::fs::remove_file(&config).unwrap();
        std::fs::write(&config, &bytes).unwrap();

        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(end.kept(), said);
        assert_eq!(std::fs::read_to_string(&config).unwrap(), bytes);
        let calls = std::fs::read_to_string(lab.home.join("openclaw-calls")).unwrap_or_default();
        assert!(!calls.contains("config set"), "no default ran: {calls}");
        assert!(!record.exists());
    }
}

/// Leftover receipts of an install's sessions in `home`, its installer's
/// and its fresh-install defaults', by file name.
fn installer_receipts(home: &Path) -> Vec<String> {
    let mut found: Vec<String> = std::fs::read_dir(home)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|file| {
            file.starts_with(".enclos-installer-") || file.starts_with(".enclos-default-")
        })
        .collect();
    found.sort();
    found
}

/// The backend's wrapper exits 0, but the installer never ran inside it
/// (here: the wrapper runs something other than enclos's install script).
/// A zero exit is no proof that the installer ran: nothing is recorded as
/// installed, the destinations are revoked, and the error, all `--json`
/// gives, says the settings enclos created stay with their record. The retry
/// runs the real installer, creates nothing, and installs.
#[test]
fn a_zero_exit_without_the_installer_running_records_nothing_and_keeps_the_created_settings() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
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
        said.contains(&format!(
            "with the fresh-install record {} that says enclos created them",
            record.display()
        )),
        "{said}"
    );
    assert!(!lab.home.join(".local/share/openclaw").exists());
    assert!(installer_receipts(&lab.home).is_empty());
    assert_eq!(lab.runtime(), None);
    assert!(!lab.allows("registry.npmjs.org"));
    let created = std::fs::read(lab.home.join(".openclaw/openclaw.json")).unwrap();
    let left = std::fs::read(&record).unwrap();
    let expected = crate::engine::interrupted_install_guidance(&lab.name, RuntimeKind::OpenClaw);
    assert!(said.contains(&expected), "{said}");
    assert!(
        !said.contains("runs the installer again"),
        "uncertain zero-exit must not promise in-place retry: {said}"
    );
    assert!(
        lab.engine
            .layout
            .sandbox_dir(lab.name.as_str())
            .join("install-in-progress")
            .is_file(),
        "zero-exit wrapper missing receipt must preserve durable install-in-progress marker"
    );

    // Next use (DryRun and Yes) stops with the shared guidance and leaves the
    // sandbox untouched.
    for confirm in [Confirm::DryRun, Confirm::Yes] {
        let retry_err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, confirm)
            .unwrap_err();
        let retry_said = retry_err.to_string();
        assert!(retry_said.contains(&expected), "{retry_said}");
        assert_eq!(std::fs::read(&record).unwrap(), left);
        assert_eq!(
            std::fs::read(lab.home.join(".openclaw/openclaw.json")).unwrap(),
            created
        );
    }
    assert!(installer_receipts(&lab.home).is_empty());
}

/// A zero exit with a receipt file at the attempt's name that does not hold
/// the attempt's nonce (as something other than enclos's install script
/// would leave it) is no evidence either: nothing is recorded, the created
/// settings stay with their record, and the file, which is not enclos's,
/// is kept byte for byte.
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
    assert!(said.contains("is kept as it is"), "{said}");
    let receipts = installer_receipts(&lab.home);
    assert_eq!(receipts.len(), 1, "{receipts:?}");
    assert_eq!(
        std::fs::read_to_string(lab.home.join(&receipts[0])).unwrap(),
        "forged\n"
    );
    let left = std::fs::read_to_string(&record).unwrap();
    assert!(left.ends_with("phase=created\n"), "{left}");
    assert_eq!(lab.runtime(), None);
    assert!(!lab.allows("registry.npmjs.org"));
    assert!(!lab.home.join("openclaw-calls").exists());
}

/// enclos dies after the installer exited 0, before it reads the receipt (a
/// panic, which skips what a kill would skip): the settings it created
/// stay, with the `created` record, and the receipt in the home, which no
/// later attempt reads. No destination of the runtime is in force: none
/// was allowed before recording. A person then removes the default on the
/// host. The retry creates nothing, runs the installer again, keeps the
/// person's file and says the default is not set.
#[test]
fn a_crash_after_the_installer_exited_keeps_the_created_settings_for_the_retry() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.after_installer_exit = Some(Box::new(|_, _| {
        panic!("simulated process death after the installer exited 0");
    }));
    let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        lab.engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
    }));
    assert!(died.is_err(), "the attempt must die at the injected point");
    drop(ops);
    assert!(lab.home.join(".local/share/openclaw/bin/openclaw").exists());
    assert_eq!(installer_receipts(&lab.home).len(), 1);
    assert!(
        std::fs::read_to_string(&record)
            .unwrap()
            .ends_with("phase=created\n")
    );
    assert!(!lab.allows("registry.npmjs.org"));
    assert_eq!(lab.runtime(), None);
    assert!(
        lab.engine
            .layout
            .sandbox_dir(lab.name.as_str())
            .join("install-in-progress")
            .is_file(),
        "process death before receipt/record commit must preserve durable marker"
    );

    let config = lab.home.join(".openclaw/openclaw.json");
    std::fs::write(&config, "{}").unwrap();
    let expected = crate::engine::interrupted_install_guidance(&lab.name, RuntimeKind::OpenClaw);
    for confirm in [Confirm::DryRun, Confirm::Yes] {
        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, confirm)
            .unwrap_err();
        assert!(err.to_string().contains(&expected), "{err}");
    }
    assert_eq!(std::fs::read_to_string(&config).unwrap(), "{}");
    assert!(record.exists());
    assert_eq!(
        installer_receipts(&lab.home).len(),
        1,
        "the dead attempt's receipt is left as it was"
    );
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
    // `phase=created` record on disk: recreated sandbox refuses it fail-closed,
    // and keeps it byte for byte.
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let old_started = fresh_record(
            &lab,
            RuntimeKind::OpenClaw,
            crate::engine::runtime::FreshInstallPhase::Created,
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
        assert_eq!(std::fs::read_to_string(&record).unwrap(), old_started);
    }
}

/// The fresh-install record this enclos writes, for `lab`'s sandbox
/// instance, `kind` and `phase`.
fn fresh_record(
    lab: &Lab,
    kind: RuntimeKind,
    phase: crate::engine::runtime::FreshInstallPhase,
) -> String {
    let instance_id = lab
        .engine
        .state
        .get(&lab.name)
        .unwrap()
        .unwrap()
        .instance_id;
    crate::engine::runtime::FreshInstallRecord {
        runtime: kind,
        instance_id,
        attempt_id: "attempt-fixture-1".to_owned(),
        phase,
    }
    .format()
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

/// The audit log, except that closing the first entry of `failed` fails, as
/// when the disk fills after the command's work committed.
struct FinishFailingAudit {
    inner: crate::audit::jsonl::JsonlAuditLog,
    failed: &'static str,
    entry: std::cell::Cell<Option<u64>>,
    done: std::cell::Cell<bool>,
}

impl crate::audit::AuditLog for FinishFailingAudit {
    fn begin<'l>(
        &self,
        lock: &'l crate::state::StateLock,
        intent: crate::model::audit::Intent,
    ) -> crate::audit::Result<crate::audit::AuditTicket<'l>> {
        let fails = intent.command == self.failed && !self.done.get();
        let ticket = self.inner.begin(lock, intent)?;
        if fails {
            self.entry.set(Some(ticket.entry()));
            self.done.set(true);
        }
        Ok(ticket)
    }

    fn finish(
        &self,
        ticket: crate::audit::AuditTicket<'_>,
        outcome: crate::model::audit::Outcome,
    ) -> crate::audit::Result<()> {
        if self.entry.get() == Some(ticket.entry()) {
            self.entry.set(None);
            let _ = ticket.into_entry();
            return Err(crate::audit::AuditError::Io {
                path: "audit.jsonl".into(),
                source: std::io::Error::other("injected audit finish failure"),
            });
        }
        self.inner.finish(ticket, outcome)
    }

    fn finish_entry(
        &self,
        lock: &crate::state::StateLock,
        entry: u64,
        outcome: crate::model::audit::Outcome,
    ) -> crate::audit::Result<()> {
        self.inner.finish_entry(lock, entry, outcome)
    }

    fn entries(
        &self,
        filter: &crate::model::audit::AuditFilter,
    ) -> crate::audit::Result<Vec<crate::model::audit::AuditEntry>> {
        self.inner.entries(filter)
    }

    fn verify(&self) -> crate::audit::Result<crate::model::audit::VerifyReport> {
        self.inner.verify()
    }

    fn check(&self) -> crate::audit::Result<()> {
        self.inner.check()
    }
}

/// Closing the audit entry of an install's first phase fails: the install
/// stops, and no destination of the runtime is in force, as that phase
/// allows none before the runtime is recorded. The settings created before
/// it stay, with their record, and the error says so. Closing the audit
/// entry of the creation itself failing likewise leaves them, recorded
/// `created`, and says so.
#[test]
fn an_audit_failure_after_the_first_phase_leaves_no_destination_in_force() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    for failed in ["runtime install", "runtime fresh settings"] {
        let mut lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let before = lab.engine.policy(&lab.name).unwrap().version.version;
        lab.engine.audit = Box::new(FinishFailingAudit {
            inner: crate::audit::jsonl::JsonlAuditLog::new(lab.engine.layout.audit_log()),
            failed,
            entry: std::cell::Cell::new(None),
            done: std::cell::Cell::new(false),
        });
        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap_err();
        let said = err.to_string();
        assert!(said.contains("injected audit finish failure"), "{said}");
        assert!(
            said.contains("that says enclos created them"),
            "{failed}: {said}"
        );
        assert!(!lab.allows("registry.npmjs.org"), "{failed}");
        assert!(lab.engine.policy(&lab.name).unwrap().version.version >= before);
        assert!(!lab.home.join("openclaw-calls").exists(), "nothing ran");
        assert!(
            std::fs::read_to_string(&record)
                .unwrap()
                .ends_with("phase=created\n"),
            "{failed}"
        );
        assert_eq!(
            read_openclaw_allow_legacy_auth(&lab.home),
            Some(serde_json::Value::Bool(false))
        );
    }
}

/// Makes the active policy of `lab`'s sandbox, which has no runtime
/// recorded, one resolved with OpenClaw's layer, as an install of an earlier
/// enclos left it when it stopped before it could take its destinations
/// back. No install of this enclos leaves this: it allows nothing before the
/// runtime is recorded.
fn with_a_legacy_install_policy(lab: &Lab) {
    lab.engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let overrides = lab.engine.layout.read_policy(lab.name.as_str())?;
                lab.engine.save_policy_for_runtime(
                    lock,
                    &alice(),
                    &lab.name,
                    &overrides,
                    Some(RuntimeKind::OpenClaw),
                )
            },
        )
        .unwrap();
    assert!(lab.allows("registry.npmjs.org"));
    assert_eq!(lab.runtime(), None);
}

/// An install stopped at any point before its runtime is recorded (an
/// error after it prepared, an error just before its installer is spawned,
/// or enclos dying after the installer exited) leaves no destination of the
/// runtime in force and no policy version of its own: there is nothing for
/// a caller, a later command or a timer to take back, whatever survives in
/// the sandbox.
#[test]
fn an_install_stopped_before_its_runtime_is_recorded_leaves_no_destination_in_force() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    for stop in ["after prepare", "before spawn", "death after the installer"] {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let before = lab.engine.policy(&lab.name).unwrap();
        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        let fail = |what: &str| -> Result<()> {
            Err(Error::Session {
                what: format!("simulated stop {what}"),
            })
        };
        match stop {
            "after prepare" => ops.after_prepare = Some(Box::new(move |_, _| fail(stop))),
            "before spawn" => ops.before_spawn = Some(Box::new(move |_, _| fail(stop))),
            _ => {
                ops.after_installer_exit = Some(Box::new(|_, _| {
                    panic!("simulated process death after the installer exited 0");
                }))
            }
        }
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            lab.engine.install_runtime_with_ops(
                &alice(),
                &lab.name,
                &runtime,
                Confirm::Yes,
                &mut ops,
            )
        }));
        drop(ops);
        assert!(!matches!(ended, Ok(Ok(_))), "{stop}: the install must stop");
        let after = lab.engine.policy(&lab.name).unwrap();
        assert_eq!(after.version, before.version, "{stop}");
        assert_eq!(after.snapshot.id, before.snapshot.id, "{stop}");
        assert!(after.snapshot.inputs.adapter.is_none(), "{stop}");
        assert!(!lab.allows("registry.npmjs.org"), "{stop}");
        assert_eq!(lab.runtime(), None, "{stop}");
    }
}

/// An install of an earlier enclos that died with its runtime's
/// destinations in force left them active with no runtime recorded. The
/// next launch in that sandbox, here an `exec`, does not run under them: it
/// revokes them first, and its session is recorded under the policy without
/// them.
#[test]
fn a_launch_after_a_legacy_interrupted_install_runs_without_its_destinations() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    with_a_legacy_install_policy(&lab);

    let end = done(
        lab.engine
            .exec(
                &alice(),
                &lab.name,
                vec!["/usr/bin/true".into()],
                Confirm::Yes,
            )
            .unwrap(),
    );
    assert_eq!(end.exit, 0);
    assert!(!lab.allows("registry.npmjs.org"));
    let active = lab.engine.policy(&lab.name).unwrap();
    let sessions = lab.engine.state.sessions(&lab.name, false).unwrap();
    let last = sessions.last().expect("the exec session");
    assert_eq!(last.version, active.version.version);
    assert_eq!(last.snapshot, active.snapshot.id);
    assert_eq!(lab.runtime(), None);
}

/// When enclos cannot tell whether an install still holds the install lock,
/// it cannot tell whether the temporary destinations in force are an
/// abandoned install's: the launch starts nothing, records no session and
/// leaves the policy as it is. Once the lock can be checked, the launch
/// revokes them and starts.
#[test]
fn a_launch_that_cannot_check_for_an_abandoned_install_starts_nothing() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    with_a_legacy_install_policy(&lab);
    let held = lab.engine.policy(&lab.name).unwrap();

    // Something other than a lock file where the install lock is: it cannot
    // be opened, so whether an install holds it cannot be told.
    let lock = lab.engine.install_lock_path(&lab.name);
    let _ = std::fs::remove_file(&lock);
    std::fs::create_dir(&lock).unwrap();
    let sessions_before = lab.engine.state.sessions(&lab.name, false).unwrap().len();
    let ran = lab.home.join("ran");
    let command: Vec<std::ffi::OsString> = vec![
        "/bin/sh".into(),
        "-c".into(),
        format!("touch '{}'", ran.display()).into(),
    ];
    let err = lab
        .engine
        .exec(&alice(), &lab.name, command.clone(), Confirm::Yes)
        .unwrap_err();
    assert!(err.to_string().contains("runtime install lock"), "{err}");
    assert!(!ran.exists(), "nothing ran");
    assert_eq!(
        lab.engine.state.sessions(&lab.name, false).unwrap().len(),
        sessions_before,
        "no session was recorded"
    );
    let after = lab.engine.policy(&lab.name).unwrap();
    assert_eq!(after.version.version, held.version.version);
    assert_eq!(lab.runtime(), None);

    std::fs::remove_dir(&lock).unwrap();
    let end = done(
        lab.engine
            .exec(&alice(), &lab.name, command, Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(end.exit, 0);
    assert!(ran.exists());
    assert!(!lab.allows("registry.npmjs.org"));
}

/// A first install allows no destination before its runtime is recorded:
/// the sandbox's one proxy cannot hold such access to the installer alone,
/// nor take it back from what already connected. So the installer starts
/// under the sandbox's policy as it is, without the runtime's layer, and no
/// policy version is added for it; only the runtime, once recorded, brings
/// its destinations.
#[test]
fn a_first_installer_runs_under_the_sandbox_policy_without_the_runtimes_destinations() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let before = lab.engine.policy(&lab.name).unwrap();
    let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    let saw = std::rc::Rc::clone(&seen);
    ops.before_spawn = Some(Box::new(move |engine, name| {
        let view = engine.policy(name)?;
        let allowed = view
            .snapshot
            .policy
            .net
            .allow
            .iter()
            .any(|d| d == "registry.npmjs.org");
        *saw.borrow_mut() = Some((
            allowed,
            view.snapshot.inputs.adapter.is_some(),
            view.version.version,
        ));
        Ok(())
    }));
    let end = done(
        lab.engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap(),
    );
    drop(ops);
    assert!(end.installed);
    assert_eq!(
        *seen.borrow(),
        Some((false, false, before.version.version)),
        "the installer starts under the policy as it was"
    );
    assert_eq!(
        read_openclaw_allow_legacy_auth(&lab.home),
        Some(serde_json::Value::Bool(false)),
        "the settings enclos created hold the default"
    );
    assert!(lab.allows("registry.npmjs.org"));
    assert_eq!(lab.runtime(), Some(RuntimeKind::OpenClaw));
}

/// A launch while a first install runs gains nothing from it: no
/// destination of the runtime is in force for anyone before it is recorded,
/// so the launch starts, under the policy without them.
#[test]
fn a_launch_during_a_first_install_gains_nothing_from_it() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let ran = lab.home.join("ran");
    let command: Vec<std::ffi::OsString> = vec![
        "/bin/sh".into(),
        "-c".into(),
        format!("touch '{}'", ran.display()).into(),
    ];
    let tried = std::rc::Rc::new(std::cell::RefCell::new(None));
    let saw = std::rc::Rc::clone(&tried);
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.after_prepare = Some(Box::new(move |engine, name| {
        let ran = engine
            .exec(&alice(), name, command.clone(), Confirm::Yes)
            .map(|_| ())
            .map_err(|e| e.to_string());
        let session = engine
            .state
            .sessions(name, false)?
            .last()
            .map(|s| s.snapshot.clone());
        let held = engine.policy(name)?.snapshot;
        *saw.borrow_mut() = Some((ran, session, held));
        Ok(())
    }));
    let end = done(
        lab.engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap(),
    );
    drop(ops);
    assert!(end.installed);
    let (ran_during, session, held) = tried.borrow().clone().expect("the launch was tried");
    ran_during.expect("a launch during the install starts");
    assert!(ran.exists());
    assert!(held.inputs.adapter.is_none());
    assert!(
        !held
            .policy
            .net
            .allow
            .contains(&"registry.npmjs.org".to_owned())
    );
    assert_eq!(session, Some(held.id), "it ran under that policy");
}

/// A runtime layer in force with no runtime recorded that appears while an
/// install holds its lock (as an earlier enclos's would leave it) is not
/// that install's: this enclos's installs allow nothing before recording.
/// So the installer does not start under it either, the install fails, and
/// no launch runs under it until it is revoked.
#[test]
fn an_installer_never_starts_under_a_runtime_layer_it_did_not_bring() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.after_prepare = Some(Box::new(|engine, name| {
        engine.write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let overrides = engine.layout.read_policy(name.as_str())?;
                engine.save_policy_for_runtime(
                    lock,
                    &alice(),
                    name,
                    &overrides,
                    Some(RuntimeKind::OpenClaw),
                )
            },
        )?;
        Ok(())
    }));
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    drop(ops);
    let said = err.to_string();
    assert!(said.contains("runtime install is in progress"), "{said}");
    assert!(
        !lab.home.join(".local/share/openclaw").exists(),
        "the installer did not run"
    );
    assert_eq!(lab.runtime(), None);

    // The next launch revokes it before it starts.
    let end = done(
        lab.engine
            .exec(
                &alice(),
                &lab.name,
                vec!["/usr/bin/true".into()],
                Confirm::Yes,
            )
            .unwrap(),
    );
    assert_eq!(end.exit, 0);
    assert!(!lab.allows("registry.npmjs.org"));
}

/// A fresh install does not create its runtime's settings while another
/// session of the sandbox runs, as that session could write the home
/// meanwhile: it changes nothing, and allows nothing. Once the session
/// ended, the install goes on.
#[test]
fn a_fresh_install_creates_nothing_beside_a_running_session() {
    use std::os::unix::process::CommandExt;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    let mut running = spawn_unmarked(
        std::process::Command::new("/bin/sleep")
            .arg("60")
            .process_group(0),
    )
    .unwrap();
    {
        let lock = lab.engine.state.lock().unwrap();
        let sandbox = lab.engine.state.get(&lab.name).unwrap().unwrap();
        let session = crate::model::session::SessionRecord {
            id: crate::model::session::SessionId(0),
            sandbox: lab.name.clone(),
            kind: crate::model::session::SessionKind::Interactive,
            service: None,
            version: 1,
            snapshot: crate::model::policy::SnapshotId("s".into()),
            compiled: None,
            pgid: Some(running.id()),
            root: crate::lifecycle::process::reference_of_child(&running).unwrap(),
            cgroup: None,
            tracked: Vec::new(),
            started_at: crate::model::now(),
            ended_at: None,
        };
        lab.engine
            .state
            .start_session(&lock, &session, &sandbox)
            .unwrap();
    }
    let before = lab.engine.policy(&lab.name).unwrap().version.version;
    let err = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("still run"), "{said}");
    assert!(said.contains("initial settings"), "{said}");
    assert!(said.contains("enclos sandbox stop"), "{said}");
    assert!(!lab.allows("registry.npmjs.org"));
    assert_eq!(
        lab.engine.policy(&lab.name).unwrap().version.version,
        before
    );
    assert!(!record.exists());
    assert!(!lab.home.join(".openclaw").exists(), "nothing created");
    assert!(
        !lab.home.join(".local/share/openclaw").exists(),
        "the installer did not run"
    );

    running.kill().unwrap();
    running.wait().unwrap();
    let end = done(
        lab.engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.installed);
}

/// The installer ran, then recording the runtime fails: no destination of
/// the runtime is in force with no runtime, as none was allowed before
/// recording. The `created` record stays, and a retry installs without
/// writing the settings again.
#[test]
fn a_runtime_record_that_cannot_be_written_leaves_no_destination_in_force() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.before_recording_runtime = Some(Box::new(|_, _| {
        Err(Error::Session {
            what: "injected runtime record failure".into(),
        })
    }));
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    drop(ops);
    assert!(
        err.to_string().contains("injected runtime record failure"),
        "{err}"
    );
    assert_eq!(lab.runtime(), None);
    assert!(!lab.allows("registry.npmjs.org"));
    assert_eq!(
        read_openclaw_allow_legacy_auth(&lab.home),
        Some(serde_json::Value::Bool(false))
    );
    assert!(
        err.to_string().contains("that says enclos created them"),
        "{err}"
    );
    let expected = crate::engine::interrupted_install_guidance(&lab.name, RuntimeKind::OpenClaw);
    assert!(err.to_string().contains(&expected), "{err}");
    assert!(
        !err.to_string().contains("runs the installer again"),
        "{err}"
    );
    assert!(String::from_utf8_lossy(&std::fs::read(&record).unwrap()).ends_with("phase=created\n"));
    assert!(
        lab.engine
            .layout
            .sandbox_dir(lab.name.as_str())
            .join("install-in-progress")
            .is_file(),
        "failed record commit must preserve durable install-in-progress marker"
    );

    let retry_err = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
        .unwrap_err();
    assert!(retry_err.to_string().contains(&expected), "{retry_err}");
    assert!(record.exists());
}

/// The installer session exits 0 without the attempt's receipt, and ending
/// the install then fails too, in its audit entry: the error says both, and
/// the record the attempt kept, rather than only the cleanup's failure,
/// and that no destination was allowed for the attempt. This is the text
/// `--json` gives as `error.message`.
#[test]
fn a_missing_receipt_and_a_failed_cleanup_are_both_said_with_the_record() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let mut lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    lab.engine.audit = Box::new(FinishFailingAudit {
        inner: crate::audit::jsonl::JsonlAuditLog::new(lab.engine.layout.audit_log()),
        failed: "runtime install failed",
        entry: std::cell::Cell::new(None),
        done: std::cell::Cell::new(false),
    });
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.installer_command = Some(Box::new(|_| {
        SandboxCommand::from_words(&["/bin/sh", "-c", "exit 0"])
    }));
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    drop(ops);
    let Error::CleanupFailed { left, .. } = &err else {
        panic!("expected CleanupFailed, got: {err}");
    };
    assert!(left.contains("could not finish ending"), "{left}");
    assert!(left.contains("allows no destination"), "{left}");
    let said = err.to_string();
    assert!(
        said.contains("cannot tell whether the installer ran"),
        "{said}"
    );
    assert!(said.contains("Nothing was recorded as installed"), "{said}");
    assert!(said.contains(&record.display().to_string()), "{said}");
    assert!(said.contains("injected audit finish failure"), "{said}");
    let kept = std::fs::read_to_string(&record).unwrap();
    assert!(kept.ends_with("phase=created\n"), "{kept}");
    assert_eq!(lab.runtime(), None);
    assert!(!lab.allows("registry.npmjs.org"));
}

/// Makes the active policy of `lab`'s sandbox one an older enclos resolved
/// from the same `policy.toml` with OpenClaw's destinations, whose template
/// then kept the sandbox to an allowlist: resolved again by this enclos, it
/// reaches the public web.
fn with_an_older_temporary_policy(lab: &Lab) -> crate::model::policy::PolicySnapshot {
    lab.engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let (_, active) = lab.engine.state.active_policy(&lab.name)?.unwrap();
                assert!(active.inputs.adapter.is_some());
                let mut inputs = active.inputs.clone();
                inputs.enclos_version = "0.0.1".into();
                let mut policy = active.policy.clone();
                assert_eq!(policy.net.mode, crate::model::policy::NetMode::Public);
                policy.net.mode = crate::model::policy::NetMode::Allowlist;
                let text = active.overrides_text().to_owned();
                let older = crate::model::policy::PolicySnapshot::new(
                    crate::policy::snapshot_id(&inputs, &policy),
                    inputs,
                    policy,
                    text.clone(),
                )
                .unwrap();
                lab.engine
                    .store_policy(lock, &alice(), &lab.name, &text, &older, None)?;
                Ok(older)
            },
        )
        .unwrap()
}

/// An install of an earlier enclos interrupted with its runtime's
/// destinations in force, which that older enclos resolved; enclos is
/// upgraded since. Taking the destinations back by resolving `policy.toml`
/// again would also apply what the upgrade changed, here the public web,
/// which nobody was asked about. The next launch refuses instead, starts
/// nothing and records no session, and so does the next install; the policy
/// stays as it was. `policy refresh` lists both changes and asks; once
/// accepted, the launch starts.
#[test]
fn a_launch_never_applies_unrelated_policy_changes_while_revoking_an_interrupted_install() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    with_a_legacy_install_policy(&lab);
    let older = with_an_older_temporary_policy(&lab);
    let held = lab.engine.policy(&lab.name).unwrap();
    assert_eq!(held.snapshot.id, older.id);

    let sessions_before = lab.engine.state.sessions(&lab.name, false).unwrap().len();
    let ran = lab.home.join("ran");
    let command: Vec<std::ffi::OsString> = vec![
        "/bin/sh".into(),
        "-c".into(),
        format!("touch '{}'", ran.display()).into(),
    ];
    let err = lab
        .engine
        .exec(&alice(), &lab.name, command.clone(), Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("resolved by another enclos"), "{said}");
    assert!(said.contains("its version"), "{said}");
    assert!(said.contains("stop allowing registry.npmjs.org"), "{said}");
    assert!(said.contains("enclos policy refresh home"), "{said}");
    assert!(!ran.exists(), "nothing ran");
    assert_eq!(
        lab.engine.state.sessions(&lab.name, false).unwrap().len(),
        sessions_before,
        "no session was recorded"
    );
    let after = lab.engine.policy(&lab.name).unwrap();
    assert_eq!(after.version.version, held.version.version);
    assert_eq!(after.snapshot.id, older.id);

    // The next install's recovery refuses the same way, before it plans.
    let err = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
        .unwrap_err();
    assert!(
        err.to_string().contains("enclos policy refresh home"),
        "{err}"
    );
    assert_eq!(lab.engine.policy(&lab.name).unwrap().snapshot.id, older.id);
    assert!(
        !lab.home.join(".local/share/openclaw").exists(),
        "the installer did not run"
    );
    assert_eq!(lab.runtime(), None);

    // Asked first, then applied.
    let err = lab
        .engine
        .policy_refresh(&alice(), &lab.name, Confirm::Ask)
        .unwrap_err();
    assert!(matches!(err, Error::NeedsConfirmation { .. }), "{err}");
    done(
        lab.engine
            .policy_refresh(&alice(), &lab.name, Confirm::Yes)
            .unwrap(),
    );
    let end = done(
        lab.engine
            .exec(&alice(), &lab.name, command, Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(end.exit, 0);
    assert!(ran.exists());
    assert!(!lab.allows("registry.npmjs.org"));
}

/// An install of an earlier enclos interrupted with its runtime's
/// destinations in force; then saving the policy that takes them back
/// fails, in the policy save itself. That policy stays recorded as active,
/// and while the save keeps failing, a launch starts nothing and records no
/// session. Once it can save, the launch revokes them and starts.
#[test]
fn a_launch_starts_nothing_while_the_policy_that_revokes_an_interrupted_install_cannot_be_saved() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    with_a_legacy_install_policy(&lab);
    let held = lab.engine.policy(&lab.name).unwrap();
    assert!(held.snapshot.inputs.adapter.is_some());
    assert!(lab.allows("registry.npmjs.org"));

    let db = rusqlite::Connection::open(lab.engine.layout.state_db()).unwrap();
    db.execute_batch(
        "CREATE TRIGGER refuse_policy BEFORE INSERT ON policy_versions
         BEGIN SELECT RAISE(ABORT, 'injected policy save failure'); END;",
    )
    .unwrap();
    let sessions_before = lab.engine.state.sessions(&lab.name, false).unwrap().len();
    let ran = lab.home.join("ran");
    let command: Vec<std::ffi::OsString> = vec![
        "/bin/sh".into(),
        "-c".into(),
        format!("touch '{}'", ran.display()).into(),
    ];
    for _ in 0..2 {
        let err = lab
            .engine
            .exec(&alice(), &lab.name, command.clone(), Confirm::Yes)
            .unwrap_err();
        let said = err.to_string();
        assert!(said.contains("could not revoke them"), "{said}");
        assert!(said.contains("injected policy save failure"), "{said}");
        assert!(!ran.exists(), "nothing ran");
        assert_eq!(
            lab.engine.state.sessions(&lab.name, false).unwrap().len(),
            sessions_before,
            "no session was recorded"
        );
        let after = lab.engine.policy(&lab.name).unwrap();
        assert_eq!(after.version.version, held.version.version);
        assert_eq!(after.snapshot.id, held.snapshot.id);
        assert!(
            lab.allows("registry.npmjs.org"),
            "the temporary policy stays"
        );
        assert_eq!(lab.runtime(), None);
    }

    db.execute_batch("DROP TRIGGER refuse_policy;").unwrap();
    let end = done(
        lab.engine
            .exec(&alice(), &lab.name, command, Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(end.exit, 0);
    assert!(ran.exists());
    assert!(!lab.allows("registry.npmjs.org"));
}

/// A stored policy version resolved with a runtime's layer that the
/// sandbox has no runtime recorded for (here an earlier enclos's
/// interrupted install, revoked since) is history, never authority: `policy
/// rollback` to it is refused, dry run included, and changes nothing. The
/// version stays in the history as it was.
#[test]
fn a_rollback_never_restores_a_runtime_layer_without_its_runtime() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    with_a_legacy_install_policy(&lab);
    let legacy = lab.engine.policy(&lab.name).unwrap();
    done(
        lab.engine
            .exec(
                &alice(),
                &lab.name,
                vec!["/usr/bin/true".into()],
                Confirm::Yes,
            )
            .unwrap(),
    );
    assert!(!lab.allows("registry.npmjs.org"));
    let held = lab.engine.policy(&lab.name).unwrap();
    assert_ne!(held.version.version, legacy.version.version);
    for confirm in [Confirm::DryRun, Confirm::Ask, Confirm::Yes] {
        let err = lab
            .engine
            .policy_rollback(&alice(), &lab.name, legacy.version.version, confirm)
            .unwrap_err();
        let said = err.to_string();
        assert!(said.contains("openclaw"), "{said}");
        assert!(said.contains("no runtime recorded"), "{said}");
        let after = lab.engine.policy(&lab.name).unwrap();
        assert_eq!(after.version.version, held.version.version);
        assert_eq!(after.snapshot.id, held.snapshot.id);
        assert!(after.pending.is_none());
        assert!(!lab.allows("registry.npmjs.org"));
    }
    let history = lab.engine.policy_history(&lab.name).unwrap();
    let kept = history
        .versions
        .iter()
        .find(|v| v.version == legacy.version.version)
        .expect("the version stays in the history");
    assert_eq!(kept.snapshot, legacy.snapshot.id);
}

/// A pending policy resolved with a runtime's layer that the sandbox has no
/// runtime recorded for (as an earlier enclos could leave beside an
/// interrupted install) is never applied: `policy apply` refuses before it
/// stops anything, the pending policy stays as it is, and so does the
/// active one.
#[test]
fn a_pending_runtime_layer_without_its_runtime_is_never_applied() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let held = lab.engine.policy(&lab.name).unwrap();
    let pending = lab
        .engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let text = lab.engine.layout.read_policy(lab.name.as_str())?;
                let edited = format!("{text}\n[resources]\nopen_files = 64\n");
                let snapshot = lab.engine.checked_policy_with(
                    &lab.name,
                    &edited,
                    Some(crate::engine::policy::adapter_layer(RuntimeKind::OpenClaw)),
                    lab.engine.recorded_backend(&lab.name)?,
                )?;
                lab.engine
                    .state
                    .save_pending(lock, &lab.name, &snapshot, None, &alice(), None)?;
                lab.engine.layout.write_policy("home", &edited)?;
                Ok(snapshot)
            },
        )
        .unwrap();
    assert!(pending.inputs.adapter.is_some());
    for confirm in [Confirm::DryRun, Confirm::Yes] {
        let err = lab
            .engine
            .policy_apply(&alice(), &lab.name, confirm)
            .unwrap_err();
        let said = err.to_string();
        assert!(said.contains("no runtime recorded"), "{said}");
        let after = lab.engine.policy(&lab.name).unwrap();
        assert_eq!(after.version.version, held.version.version);
        assert_eq!(after.snapshot.id, held.snapshot.id);
        let (_, still) = lab.engine.state.pending_policy(&lab.name).unwrap().unwrap();
        assert_eq!(still.id, pending.id, "the pending policy is kept");
        assert!(!lab.allows("registry.npmjs.org"));
    }
}

/// The proxy enforces no runtime's layer the sandbox has no runtime
/// recorded for, whatever left it active (an earlier enclos's interrupted
/// install, a crash between writes, a restart of the proxy): it reads no
/// policy then, and so allows no new connection, until a launch or install
/// revokes it. With it revoked, or the runtime recorded, it reads the
/// policy again. A unit check of what the proxy reads, not of a live proxy.
#[test]
fn the_proxy_reads_no_policy_with_a_runtime_layer_and_no_runtime() {
    use crate::proxy::PolicySource;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let source = crate::proxy::ActivePolicy {
        store: crate::state::sqlite::SqliteStateStore::new(
            lab.engine.layout.state_db(),
            lab.engine.layout.state_lock(),
            crate::state::Wait::Command,
        ),
        sandbox: lab.name.clone(),
    };
    assert!(source.policy().is_ok());
    with_a_legacy_install_policy(&lab);
    let refused = source.policy().unwrap_err();
    assert!(refused.contains("openclaw"), "{refused}");
    assert!(refused.contains("no runtime recorded"), "{refused}");

    done(
        lab.engine
            .exec(
                &alice(),
                &lab.name,
                vec!["/usr/bin/true".into()],
                Confirm::Yes,
            )
            .unwrap(),
    );
    let read = source.policy().unwrap();
    assert!(!read.net.allow.contains(&"registry.npmjs.org".to_owned()));

    // Recorded, the runtime's layer is its own.
    let runtime = TestOpenClaw::new(lab._dir.path());
    assert!(
        done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap()
        )
        .installed
    );
    let read = source.policy().unwrap();
    assert!(read.net.allow.contains(&"registry.npmjs.org".to_owned()));
}

/// The settings a fresh OpenClaw install starts from are created by enclos,
/// whole, before its installer runs: the installer finds them, and no
/// OpenClaw command writes the default afterwards.
#[test]
fn a_fresh_install_creates_its_settings_before_the_installer_and_writes_nothing_after() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    std::fs::write(lab.home.join("installer-copies-config"), "").unwrap();
    let end = done(
        lab.engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.installed);
    assert_eq!(end.kept(), None);
    assert!(!lab.home.join("config-absent-for-installer").exists());
    let seen: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(lab.home.join("config-seen-by-installer")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        seen.pointer("/browser/extensionRelay/allowLegacyAuth"),
        Some(&serde_json::Value::Bool(false)),
        "{seen}"
    );
    let calls = std::fs::read_to_string(lab.home.join("openclaw-calls")).unwrap_or_default();
    assert!(
        !calls.contains("browser.extensionRelay.allowLegacyAuth"),
        "{calls}"
    );
    assert_eq!(
        read_openclaw_allow_legacy_auth(&lab.home),
        Some(serde_json::Value::Bool(false))
    );
    assert!(!lab.engine.fresh_install_record(&lab.name).exists());
}

/// Settings without the default, written after enclos created its own (here
/// by the installer; a person on the host is the same to enclos), are
/// theirs: kept byte for byte, never written into, and the install says the
/// default is not in force.
#[test]
fn settings_written_after_the_initial_ones_are_kept_and_an_absent_default_is_said() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    std::fs::write(lab.home.join("installer-writes-config-without-default"), "").unwrap();
    let end = done(
        lab.engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.installed);
    assert_eq!(
        std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
        r#"{"gateway":{"mode":"local"}}"#
    );
    let kept = end.kept().expect("the default not in force is said");
    assert!(
        kept.contains("browser.extensionRelay.allowLegacyAuth is not set"),
        "{kept}"
    );
    let calls = std::fs::read_to_string(lab.home.join("openclaw-calls")).unwrap_or_default();
    assert!(
        !calls.contains("browser.extensionRelay.allowLegacyAuth"),
        "{calls}"
    );
}

/// The staging folders an attempt left in `lab`'s sandbox folder.
fn staging_left(lab: &Lab) -> Vec<String> {
    std::fs::read_dir(lab.engine.layout.sandbox_dir("home"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("fresh-staging-"))
        .collect()
}

/// What an install that stopped before its installer left: no runtime, the
/// policy version it started from with none of the runtime's destinations,
/// nothing run in the sandbox.
fn assert_nothing_installed(lab: &Lab, policy: u32) {
    assert_eq!(lab.runtime(), None);
    assert_eq!(
        lab.engine.policy(&lab.name).unwrap().version.version,
        policy
    );
    assert!(!lab.allows("registry.npmjs.org"));
    assert!(
        !lab.home.join(".local/share/openclaw").exists(),
        "the installer did not run"
    );
}

/// A fresh install's dry run says it creates the settings before the
/// installer, and creates nothing. A home with anything at `~/.openclaw`, an
/// empty folder included, is not fresh: the install creates nothing there
/// and leaves it as it is. A link there, or something enclos cannot read, is
/// refused before anything changes, and what the link points to is never
/// touched.
#[test]
fn anything_at_the_settings_folder_is_left_as_it_is() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let Planned::DryRun(plan) = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::DryRun)
            .unwrap()
        else {
            panic!("a dry run installed");
        };
        let create = plan
            .changes
            .iter()
            .position(|c| c.starts_with("before the installer runs, create ~/.openclaw/openclaw.json in sandbox home, setting browser.extensionRelay.allowLegacyAuth to false"))
            .unwrap_or_else(|| panic!("{:?}", plan.changes));
        let run = plan
            .changes
            .iter()
            .position(|c| c.starts_with("run the installer"))
            .unwrap();
        assert!(create < run);
        assert!(!lab.home.join(".openclaw").exists());
        assert!(!lab.engine.fresh_install_record(&lab.name).exists());
    }
    {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        std::fs::create_dir(lab.home.join(".openclaw")).unwrap();
        let Planned::DryRun(plan) = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::DryRun)
            .unwrap()
        else {
            panic!("a dry run installed");
        };
        assert!(
            !plan.changes.iter().any(|c| c.contains("openclaw.json")),
            "{:?}",
            plan.changes
        );
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed);
        assert_eq!(end.kept(), None);
        assert!(!lab.home.join(".openclaw/openclaw.json").exists());
        assert!(!lab.engine.fresh_install_record(&lab.name).exists());
    }
    for link in [true, false] {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let outside = tempfile::tempdir().unwrap();
        match link {
            true => std::os::unix::fs::symlink(outside.path(), lab.home.join(".openclaw")).unwrap(),
            false => std::fs::write(lab.home.join(".openclaw"), "not a folder").unwrap(),
        }
        let before = lab.engine.policy(&lab.name).unwrap().version.version;
        for confirm in [Confirm::DryRun, Confirm::Yes] {
            let result = lab
                .engine
                .install_runtime_with(&alice(), &lab.name, &runtime, confirm);
            match link {
                true => {
                    let err = result.unwrap_err();
                    assert!(
                        err.to_string()
                            .contains("cannot read what is at ~/.openclaw"),
                        "{err}"
                    );
                }
                // A file is something at the folder: not fresh, and kept.
                false => {
                    result.unwrap();
                }
            }
        }
        if link {
            assert_nothing_installed(&lab, before);
            assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
        } else {
            assert_eq!(
                std::fs::read_to_string(lab.home.join(".openclaw")).unwrap(),
                "not a folder"
            );
        }
        assert!(!lab.engine.fresh_install_record(&lab.name).exists());
    }
}

/// Another writer puts settings at `~/.openclaw` after the install planned,
/// right before enclos makes its staging folder: moving it into the home,
/// which replaces nothing, fails; enclos created nothing there, removes its
/// staging folder and its `intent` record, and keeps their bytes; nothing
/// else changed. The retry treats them as pre-existing and writes nothing
/// into them.
#[test]
fn settings_put_there_before_the_folder_is_made_are_kept_and_nothing_is_created() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    let before = lab.engine.policy(&lab.name).unwrap().version.version;
    let home = lab.home.clone();
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.fresh_step = Some(Box::new(move |at, _| {
        if at == crate::engine::runtime::FreshStep::Folder {
            std::fs::create_dir(home.join(".openclaw")).unwrap();
            std::fs::write(home.join(".openclaw/openclaw.json"), "{}").unwrap();
        }
        Ok(())
    }));
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    drop(ops);
    let said = err.to_string();
    assert!(!matches!(err, Error::CleanupFailed { .. }), "{said}");
    assert!(
        said.contains("~/.openclaw appeared in the sandbox home before enclos could put its own there, and is kept as it is"),
        "{said}"
    );
    assert!(said.contains("enclos created nothing"), "{said}");
    assert!(said.contains("nothing else was changed"), "{said}");
    assert_nothing_installed(&lab, before);
    assert!(!record.exists(), "the intent is taken back");
    assert!(record_leftovers(&lab).is_empty());
    assert!(staging_left(&lab).is_empty(), "{:?}", staging_left(&lab));
    assert_eq!(
        std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
        "{}"
    );

    let end = done(
        lab.engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.installed);
    assert_eq!(end.kept(), None);
    assert_eq!(
        std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
        "{}"
    );
}

/// The one staging folder an attempt made in the sandbox's folder beside
/// `home`, while it is there.
fn staging_in(home: &Path) -> PathBuf {
    let found: Vec<PathBuf> = std::fs::read_dir(home.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("fresh-staging-")
        })
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    found.into_iter().next().unwrap()
}

/// Each step before the settings' folder is moved into the home failing,
/// as a file system that cannot sync, or cannot move without replacing,
/// would; or another writer acting on the staging folder (putting
/// something in it, or an empty folder in its place) or at `~/.openclaw`
/// first: nothing is put at `~/.openclaw` by enclos, what another writer
/// put there or in its staging folder is kept, the staging folder is
/// removed only when it is still enclos's and holds only its file, and
/// the `intent` record is removed. The home is otherwise as it was. The
/// retry installs: creating the settings, or, when another writer's
/// `~/.openclaw` is there, treating it as pre-existing.
#[test]
fn a_failure_before_the_folder_is_in_the_home_creates_nothing_there() {
    use crate::engine::runtime::FreshStep;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    type Act = fn(&Path) -> std::io::Result<()>;
    let cases: [(FreshStep, &str, bool, Act); 9] = [
        (
            FreshStep::Folder,
            "making its staging folder failed",
            false,
            |_| Err(std::io::Error::other("injected mkdir failure")),
        ),
        (
            FreshStep::OpenFolder,
            "held something not enclos's",
            true,
            |home| std::fs::write(staging_in(home).join("notes"), "theirs"),
        ),
        // A link put in place of the staging folder before it is opened:
        // not followed, and kept. (An empty folder put there instead would
        // not be told apart from enclos's own: the trust boundary, the
        // sandbox's folder not being the sandbox's to write, is what keeps
        // that from the sandbox.)
        (
            FreshStep::OpenFolder,
            "opening its staging folder failed",
            true,
            |home| {
                let staging = staging_in(home);
                std::fs::remove_dir(&staging)?;
                std::os::unix::fs::symlink(home, &staging)
            },
        ),
        (
            FreshStep::Temp,
            "writing the settings failed",
            false,
            |_| Err(std::io::Error::other("injected write failure")),
        ),
        (
            FreshStep::SyncTemp,
            "syncing the settings failed",
            false,
            |_| Err(std::io::Error::other("injected sync failure")),
        ),
        (
            FreshStep::SyncFolder,
            "syncing its staging folder failed",
            false,
            |_| Err(std::io::Error::other("injected folder sync failure")),
        ),
        (
            FreshStep::Publish,
            "appeared in the sandbox home before enclos could put its own there",
            false,
            |home| std::fs::create_dir(home.join(".openclaw")),
        ),
        (
            FreshStep::Publish,
            "moving its folder into the home as ~/.openclaw failed",
            false,
            |_| Err(std::io::Error::from(std::io::ErrorKind::Unsupported)),
        ),
        // The settings' file replaced inside the staging folder by a link
        // before it is moved: kept, never followed.
        (
            FreshStep::SyncFolder,
            "syncing its staging folder failed",
            true,
            |home| {
                let file = staging_in(home).join("openclaw.json");
                std::fs::remove_file(&file)?;
                std::os::unix::fs::symlink("/etc/hostname", &file)?;
                Err(std::io::Error::other("injected after replacing the file"))
            },
        ),
    ];
    for (at, why, staging_kept, act) in cases {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let before = lab.engine.policy(&lab.name).unwrap().version.version;
        let home_before = home_snapshot(&lab.home);
        let home = lab.home.clone();
        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        ops.fresh_step = Some(Box::new(move |step, _| match step == at {
            true => act(&home),
            false => Ok(()),
        }));
        let err = lab
            .engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap_err();
        drop(ops);
        let said = err.to_string();
        assert!(said.contains(why), "{at:?}: {said}");
        assert!(
            said.contains("created nothing at ~/.openclaw"),
            "{at:?}: {said}"
        );
        assert!(said.contains("nothing else was changed"), "{at:?}: {said}");
        assert_nothing_installed(&lab, before);
        assert!(!record.exists(), "{at:?}: the intent is taken back");
        assert!(record_leftovers(&lab).is_empty());
        match staging_kept {
            true => {
                assert_eq!(staging_left(&lab).len(), 1, "{at:?}");
                assert!(said.contains("is kept as it is"), "{at:?}: {said}");
            }
            false => assert!(staging_left(&lab).is_empty(), "{at:?}"),
        }
        let mut home_after = home_snapshot(&lab.home);
        if why.starts_with("appeared") {
            home_after.retain(|(p, _)| p != Path::new(".openclaw"));
        }
        assert_eq!(home_after, home_before, "{at:?}");

        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed, "{at:?}");
        match why.starts_with("appeared") {
            true => assert!(!lab.home.join(".openclaw/openclaw.json").exists()),
            false => assert_eq!(
                read_openclaw_allow_legacy_auth(&lab.home),
                Some(serde_json::Value::Bool(false)),
                "{at:?}"
            ),
        }
        assert!(!record.exists());
    }
}

/// Once enclos's folder is in the home, a step failing (syncing the home,
/// recording `created`) or another writer acting before enclos checks
/// what it made (moving the folder away and putting another in its place,
/// replacing the file with a link, adding a file, or rewriting it): enclos
/// cannot show what is at `~/.openclaw` is what it made, keeps everything
/// there and wherever the other writer moved it, and keeps its `intent`
/// record. Every later install, DryRun included, refuses that record and
/// keeps it byte for byte; nothing else changed. Once a person removes it,
/// the install treats what is at `~/.openclaw` as pre-existing.
#[test]
fn a_failure_or_another_writer_after_the_folder_is_made_leaves_the_intent_for_inspection() {
    use crate::engine::runtime::FreshStep;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    type Act = fn(&Path, &Path) -> std::io::Result<()>;
    let cases: [(FreshStep, &str, Act); 7] = [
        (
            FreshStep::RecordCreated,
            "it could not record that it created them",
            |_, _| Err(std::io::Error::other("injected record failure")),
        ),
        (
            FreshStep::SyncHome,
            "syncing the sandbox home failed",
            |_, _| Err(std::io::Error::other("injected home sync failure")),
        ),
        // The folder enclos made, detached: moved elsewhere in the home,
        // with an empty one in its place.
        (
            FreshStep::Verify,
            "~/.openclaw is not the folder enclos made",
            |home, _| {
                std::fs::rename(home.join(".openclaw"), home.join(".openclaw-moved"))?;
                std::fs::create_dir(home.join(".openclaw"))
            },
        ),
        // The folder enclos made replaced with a link to elsewhere.
        (
            FreshStep::Verify,
            "~/.openclaw is not the folder enclos made",
            |home, outside| {
                std::fs::rename(home.join(".openclaw"), home.join(".openclaw-moved"))?;
                std::os::unix::fs::symlink(outside, home.join(".openclaw"))
            },
        ),
        (
            FreshStep::Verify,
            "~/.openclaw/openclaw.json is not the file enclos made",
            |home, outside| {
                std::fs::remove_file(home.join(".openclaw/openclaw.json"))?;
                std::os::unix::fs::symlink(outside, home.join(".openclaw/openclaw.json"))
            },
        ),
        (
            FreshStep::Verify,
            "~/.openclaw holds something not enclos's",
            |home, _| std::fs::write(home.join(".openclaw/notes"), "theirs"),
        ),
        (
            FreshStep::Verify,
            "does not hold what enclos wrote",
            |home, _| {
                use std::io::Write;
                std::fs::OpenOptions::new()
                    .append(true)
                    .open(home.join(".openclaw/openclaw.json"))?
                    .write_all(b" ")
            },
        ),
    ];
    for (at, why, act) in cases {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let before = lab.engine.policy(&lab.name).unwrap().version.version;
        let outside = tempfile::tempdir().unwrap();
        let (home, out) = (lab.home.clone(), outside.path().to_path_buf());
        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        ops.fresh_step = Some(Box::new(move |step, _| match step == at {
            true => act(&home, &out),
            false => Ok(()),
        }));
        let err = lab
            .engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap_err();
        drop(ops);
        let said = err.to_string();
        assert!(said.contains(why), "{at:?}: {said}");
        assert!(
            said.contains("cannot show what it created"),
            "{at:?}: {said}"
        );
        assert!(said.contains(&record.display().to_string()), "{said}");
        assert_nothing_installed(&lab, before);
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
        let left = std::fs::read(&record).unwrap();
        assert!(
            String::from_utf8_lossy(&left).ends_with("phase=intent\n"),
            "{at:?}"
        );
        assert!(record_leftovers(&lab).is_empty(), "{at:?}");
        // What another writer put there, or moved, is kept, byte for byte;
        // the folder enclos made, moved away, still holds its file alone.
        if why == "~/.openclaw holds something not enclos's" {
            assert_eq!(
                std::fs::read_to_string(lab.home.join(".openclaw/notes")).unwrap(),
                "theirs"
            );
        }
        if lab.home.join(".openclaw-moved").exists() {
            let moved: Vec<_> = std::fs::read_dir(lab.home.join(".openclaw-moved"))
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(moved, ["openclaw.json"], "{at:?}");
        }
        if why.contains("is not the file enclos made") {
            assert!(lab.home.join(".openclaw/openclaw.json").is_symlink());
        }

        let home_before = home_snapshot(&lab.home);
        for confirm in [Confirm::DryRun, Confirm::Yes, Confirm::Yes] {
            let err = lab
                .engine
                .install_runtime_with(&alice(), &lab.name, &runtime, confirm)
                .unwrap_err();
            let said = err.to_string();
            assert!(
                said.contains("was about to create its initial settings"),
                "{at:?}: {said}"
            );
            let expected =
                crate::engine::interrupted_install_guidance(&lab.name, RuntimeKind::OpenClaw);
            assert!(said.contains(&expected), "{said}");
            assert!(!said.contains("enclos connect home"), "{said}");
            assert!(!said.contains("before installing again"), "{said}");
            assert_eq!(std::fs::read(&record).unwrap(), left, "kept byte for byte");
        }
        assert_eq!(home_snapshot(&lab.home), home_before);
        assert_nothing_installed(&lab, before);

        // Inspected, the record removed: pre-existing, nothing created.
        std::fs::remove_file(&record).unwrap();
        if lab.home.join(".openclaw-moved").exists() {
            match lab.home.join(".openclaw").is_symlink() {
                true => std::fs::remove_file(lab.home.join(".openclaw")).unwrap(),
                false => std::fs::remove_dir(lab.home.join(".openclaw")).unwrap(),
            }
            std::fs::rename(lab.home.join(".openclaw-moved"), lab.home.join(".openclaw")).unwrap();
        }
        if lab.home.join(".openclaw/openclaw.json").is_symlink() {
            std::fs::remove_file(lab.home.join(".openclaw/openclaw.json")).unwrap();
        }
        let config = std::fs::read(lab.home.join(".openclaw/openclaw.json")).ok();
        let end = done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.installed, "{at:?}");
        assert_eq!(end.kept(), None);
        assert_eq!(
            std::fs::read(lab.home.join(".openclaw/openclaw.json")).ok(),
            config
        );
        assert!(!record.exists());
    }
}

/// enclos dies while creating the settings, once their folder is moved into
/// the home and before it is synced and checked (a panic, which skips what
/// a kill would skip): the `intent` record stays, and every later install
/// refuses it, byte for byte, rather than take what is there for enclos's.
#[test]
fn a_crash_while_creating_the_settings_leaves_the_intent_for_inspection() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    let before = lab.engine.policy(&lab.name).unwrap().version.version;
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.fresh_step = Some(Box::new(|at, _| {
        if at == crate::engine::runtime::FreshStep::SyncHome {
            panic!("simulated process death while creating the settings");
        }
        Ok(())
    }));
    let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        lab.engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
    }));
    assert!(died.is_err());
    drop(ops);
    let left = std::fs::read(&record).unwrap();
    assert!(String::from_utf8_lossy(&left).ends_with("phase=intent\n"));
    assert!(lab.home.join(".openclaw/openclaw.json").exists());
    for confirm in [Confirm::DryRun, Confirm::Yes] {
        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, confirm)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("was about to create its initial settings"),
            "{err}"
        );
    }
    assert_eq!(std::fs::read(&record).unwrap(), left);
    assert_nothing_installed(&lab, before);
}

/// The `created` record is in place but its folder cannot be synced: the
/// install cannot show its completion durable, so it stops before the
/// policy is saved and the installer runs, keeps the record, and says
/// what it is and what is not known. A retry relies on it only once it
/// can sync it again.
#[test]
fn a_created_record_whose_folder_cannot_be_synced_stops_before_the_installer() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
    let saw = std::rc::Rc::clone(&seen);
    let record = lab.engine.fresh_install_record(&lab.name);
    let record_path = record.clone();
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    let mut syncs = 0;
    ops.sync_dir = Box::new(move |dir| {
        syncs += 1;
        match syncs {
            // The `intent` record's, then the `created` record's.
            2 => {
                *saw.borrow_mut() = std::fs::read_to_string(&record_path).ok();
                Err(std::io::Error::other("injected sync failure"))
            }
            _ => dir.sync_all(),
        }
    });
    let before = lab.engine.policy(&lab.name).unwrap().version.version;
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    drop(ops);
    let said = err.to_string();
    assert!(said.contains("injected sync failure"), "{said}");
    assert!(said.contains("cannot show that record durable"), "{said}");
    assert!(said.contains("The installer did not run"), "{said}");
    assert!(said.contains("says `created`"), "{said}");
    assert!(
        seen.borrow()
            .as_deref()
            .is_some_and(|text| text.ends_with("phase=created\n")),
        "{:?}",
        seen.borrow()
    );
    // Nothing ran, and the temporary destinations were never allowed.
    assert_nothing_installed(&lab, before);
    assert!(!lab.home.join("openclaw-calls").exists());
    assert!(record_leftovers(&lab).is_empty());
    let created = std::fs::read(&record).unwrap();
    assert!(String::from_utf8_lossy(&created).ends_with("phase=created\n"));

    // While its folder still cannot be synced, a retry does not rely on
    // that record: it refuses, and keeps it.
    crate::engine::runtime::PLAN_SYNC_FAILS.with(|f| f.set(true));
    let refused = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes);
    crate::engine::runtime::PLAN_SYNC_FAILS.with(|f| f.set(false));
    let said = refused.unwrap_err().to_string();
    assert!(said.contains("injected planning sync failure"), "{said}");
    assert!(said.contains("does not rely on it"), "{said}");
    assert_eq!(std::fs::read(&record).unwrap(), created);
    assert_nothing_installed(&lab, before);

    // Once it can, the retry syncs it, relies on it, and installs without
    // creating the settings again.
    let config = std::fs::read(lab.home.join(".openclaw/openclaw.json")).unwrap();
    let end = done(
        lab.engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.installed);
    assert_eq!(
        std::fs::read(lab.home.join(".openclaw/openclaw.json")).unwrap(),
        config
    );
    assert!(!record.exists());
}

/// The `intent` record is written and its folder cannot be synced, then
/// taking it back fails too, in its removal or in syncing that removal:
/// the error says what is left and what is not known, never that nothing
/// was changed. A record left behind is refused by the retry, kept as it
/// is.
#[test]
fn a_failed_rollback_of_the_intent_record_is_said_as_it_is() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    for unlink_fails in [true, false] {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let before = lab.engine.policy(&lab.name).unwrap().version.version;
        let mut ops = match unlink_fails {
            true => record_removal_fails(),
            false => crate::engine::runtime::FreshInstallOps::real(),
        };
        let mut syncs = 0;
        ops.sync_dir = Box::new(move |dir| {
            syncs += 1;
            match (syncs, unlink_fails) {
                (1, _) | (2, false) => Err(std::io::Error::other(format!(
                    "injected sync failure {syncs}"
                ))),
                _ => dir.sync_all(),
            }
        });
        let err = lab
            .engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap_err();
        drop(ops);
        let Error::CleanupFailed { left, .. } = &err else {
            panic!("expected CleanupFailed, got: {err}");
        };
        let said = err.to_string();
        assert!(said.contains("injected sync failure 1"), "{said}");
        assert!(said.contains("created nothing"), "{said}");
        assert!(!said.contains("nothing else was changed"), "{said}");
        assert_nothing_installed(&lab, before);
        assert!(!lab.home.join(".openclaw").exists());
        assert!(
            record_leftovers(&lab).is_empty(),
            "{:?}",
            record_leftovers(&lab)
        );
        match unlink_fails {
            true => {
                assert!(left.contains("could not be removed"), "{left}");
                assert!(left.contains("injected record removal failure"), "{left}");
                assert!(left.contains("says `intent`"), "{left}");
                let kept = std::fs::read_to_string(&record).unwrap();
                assert!(kept.ends_with("phase=intent\n"), "{kept}");
                let err = lab
                    .engine
                    .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                    .unwrap_err();
                assert!(
                    err.to_string()
                        .contains("was about to create its initial settings"),
                    "{err}"
                );
                assert_eq!(std::fs::read_to_string(&record).unwrap(), kept);
            }
            false => {
                assert!(left.contains("removed the record it wrote"), "{left}");
                assert!(left.contains("injected sync failure 2"), "{left}");
                assert!(left.contains("a crash could bring it back"), "{left}");
                assert!(!record.exists());
            }
        }
    }
}

/// The `intent` record that cannot be written, or whose folder cannot be
/// synced after it is linked, is not shown durable: enclos creates nothing,
/// takes back what it wrote, and changes nothing else. The retry creates the
/// settings and installs.
#[test]
fn an_intent_record_that_cannot_be_made_durable_creates_nothing() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    for sync in [false, true] {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let before = lab.engine.policy(&lab.name).unwrap().version.version;
        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        match sync {
            false => {
                ops.fresh_step = Some(Box::new(|at, _| match at {
                    crate::engine::runtime::FreshStep::RecordIntent => {
                        Err(std::io::Error::other("injected record failure"))
                    }
                    _ => Ok(()),
                }))
            }
            true => {
                let mut syncs = 0;
                ops.sync_dir = Box::new(move |dir| {
                    syncs += 1;
                    match syncs {
                        1 => Err(std::io::Error::other("injected record failure")),
                        _ => dir.sync_all(),
                    }
                })
            }
        }
        let err = lab
            .engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap_err();
        drop(ops);
        let said = err.to_string();
        assert!(said.contains("injected record failure"), "{said}");
        assert!(said.contains("created nothing"), "{said}");
        assert_nothing_installed(&lab, before);
        assert!(!lab.home.join(".openclaw").exists());
        assert!(!record.exists());
        assert!(record_leftovers(&lab).is_empty());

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
    }
}

/// A fresh-install record that is not a `created` one this enclos wrote for
/// this sandbox instance and OpenClaw (an earlier format, another
/// runtime's, another instance's, an `intent`, or anything else) is refused
/// by DryRun and the install alike, kept byte for byte; nothing is created
/// and nothing changes. A Hermes install, which has no fresh settings,
/// leaves such a record as it is.
#[test]
fn a_record_enclos_cannot_rely_on_is_refused_and_kept() {
    use crate::engine::runtime::{FreshInstallPhase, FreshInstallRecord};
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    /// The record's bytes, made for a lab's sandbox instance.
    type Bytes = Box<dyn Fn(&Lab) -> String>;
    let fixed = |text: &'static str| -> Bytes { Box::new(move |_| text.to_owned()) };
    let records: Vec<(Bytes, &str)> = vec![
        (fixed("openclaw\n"), "not one this enclos writes"),
        (fixed("hermes\n"), "not one this enclos writes"),
        (fixed(""), "not one this enclos writes"),
        (fixed("uncommitted\n"), "not one this enclos writes"),
        (
            fixed("v2\nruntime=openclaw\ninstance=x\nattempt=y\nphase=succeeded\n"),
            "not one this enclos writes",
        ),
        (
            Box::new(|lab| {
                let mut text = fresh_record(lab, RuntimeKind::OpenClaw, FreshInstallPhase::Created);
                text.push_str("home=0\n");
                text
            }),
            "not one this enclos writes",
        ),
        (
            Box::new(|_| {
                FreshInstallRecord {
                    runtime: RuntimeKind::OpenClaw,
                    instance_id: "another-instance".into(),
                    attempt_id: "a".into(),
                    phase: FreshInstallPhase::Created,
                }
                .format()
            }),
            "belongs to another sandbox instance",
        ),
        (
            Box::new(|lab| fresh_record(lab, RuntimeKind::Hermes, FreshInstallPhase::Created)),
            "is hermes's, not openclaw's",
        ),
        (
            Box::new(|lab| fresh_record(lab, RuntimeKind::OpenClaw, FreshInstallPhase::Intent)),
            "was about to create its initial settings",
        ),
    ];
    for (bytes, why) in records {
        let lab = Lab::new();
        let runtime = TestOpenClaw::new(lab._dir.path());
        let record = lab.engine.fresh_install_record(&lab.name);
        let bytes = bytes(&lab);
        std::fs::write(&record, &bytes).unwrap();
        let before = lab.engine.policy(&lab.name).unwrap().version.version;
        for confirm in [Confirm::DryRun, Confirm::Yes] {
            let err = lab
                .engine
                .install_runtime_with(&alice(), &lab.name, &runtime, confirm)
                .unwrap_err();
            let said = err.to_string();
            assert!(said.contains(why), "{bytes:?}: {said}");
            assert!(said.contains("It is kept as it is"), "{said}");
        }
        assert_eq!(std::fs::read_to_string(&record).unwrap(), bytes);
        assert!(!lab.home.join(".openclaw").exists(), "nothing created");
        assert_nothing_installed(&lab, before);
    }

    let lab = Lab::new();
    let record = lab.engine.fresh_install_record(&lab.name);
    std::fs::write(&record, "openclaw\n").unwrap();
    assert!(done(lab.install(INSTALLS, Confirm::Yes).unwrap()).installed);
    assert_eq!(std::fs::read_to_string(&record).unwrap(), "openclaw\n");
}

/// An install of an earlier enclos interrupted with its runtime's
/// destinations in force, whose `policy.toml` already kept them from
/// changing anything, and which that older enclos resolved: taking them
/// back changes no rule, so the next launch does, starts, and the active
/// policy no longer names the install's runtime. An edit of `policy.toml`
/// not applied stays unapplied. `policy refresh`, which finds nothing to
/// change, is not needed.
#[test]
fn a_launch_clears_an_interrupted_install_whose_destinations_changed_no_rule() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    with_a_legacy_install_policy(&lab);
    let neutral = lab
        .engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let (_, active) = lab.engine.state.active_policy(&lab.name)?.unwrap();
                assert!(active.inputs.adapter.is_some());
                let text = active.overrides_text().to_owned();
                // The rules this enclos resolves without the runtime's layer.
                let without = lab.engine.checked_policy(&lab.name, &text)?;
                assert!(without.inputs.adapter.is_none());
                let mut inputs = active.inputs.clone();
                inputs.enclos_version = "0.0.1".into();
                let older = crate::model::policy::PolicySnapshot::new(
                    crate::policy::snapshot_id(&inputs, &without.policy),
                    inputs,
                    without.policy.clone(),
                    text.clone(),
                )
                .unwrap();
                lab.engine
                    .store_policy(lock, &alice(), &lab.name, &text, &older, None)?;
                Ok(older)
            },
        )
        .unwrap();
    assert!(!lab.allows("registry.npmjs.org"));
    let text = lab.engine.layout.read_policy("home").unwrap();
    let edited = crate::engine::policy::with_allowed(&text, "unapplied.example.org")
        .unwrap()
        .unwrap();
    lab.engine.layout.write_policy("home", &edited).unwrap();

    let ran = lab.home.join("ran");
    let command: Vec<std::ffi::OsString> = vec![
        "/bin/sh".into(),
        "-c".into(),
        format!("touch '{}'", ran.display()).into(),
    ];
    let end = done(
        lab.engine
            .exec(&alice(), &lab.name, command, Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(end.exit, 0);
    assert!(ran.exists());
    let after = lab.engine.policy(&lab.name).unwrap();
    assert!(
        after.snapshot.inputs.adapter.is_none(),
        "the install's runtime is no longer named"
    );
    assert_eq!(after.snapshot.policy, neutral.policy, "no rule changed");
    assert!(!lab.allows("unapplied.example.org"));
    assert_eq!(lab.engine.layout.read_policy("home").unwrap(), edited);
    assert_eq!(lab.runtime(), None);
}

/// An install of an earlier enclos interrupted with its runtime's
/// destinations in force, which is then made one an older enclos resolved
/// with the rules this enclos resolves without the runtime, so that taking
/// the destinations back changes no rule; beside it, a pending policy,
/// resolved from `policy.toml` with an edit that waits for a restart, as
/// `pending_version` of enclos did. Returns the active and the pending
/// snapshots.
fn interrupted_with_pending(
    lab: &Lab,
    pending_version: &str,
) -> (
    crate::model::policy::PolicySnapshot,
    crate::model::policy::PolicySnapshot,
) {
    with_a_legacy_install_policy(lab);
    lab.engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let (_, active) = lab.engine.state.active_policy(&lab.name)?.unwrap();
                assert!(active.inputs.adapter.is_some());
                let text = active.overrides_text().to_owned();
                let without = lab.engine.checked_policy(&lab.name, &text)?;
                let mut inputs = active.inputs.clone();
                inputs.enclos_version = "0.0.1".into();
                let older = crate::model::policy::PolicySnapshot::new(
                    crate::policy::snapshot_id(&inputs, &without.policy),
                    inputs,
                    without.policy.clone(),
                    text.clone(),
                )
                .unwrap();
                lab.engine
                    .store_policy(lock, &alice(), &lab.name, &text, &older, None)?;
                let edited = format!("{text}\n[resources]\nopen_files = 64\n");
                let resolved = lab.engine.checked_policy(&lab.name, &edited)?;
                let mut inputs = resolved.inputs.clone();
                inputs.enclos_version = pending_version.into();
                let pending = crate::model::policy::PolicySnapshot::new(
                    crate::policy::snapshot_id(&inputs, &resolved.policy),
                    inputs,
                    resolved.policy.clone(),
                    edited.clone(),
                )
                .unwrap();
                lab.engine
                    .state
                    .save_pending(lock, &lab.name, &pending, None, &alice(), None)?;
                lab.engine.layout.write_policy("home", &edited)?;
                Ok((older, pending))
            },
        )
        .unwrap()
}

/// With a pending policy beside the interrupted install's temporary one,
/// and nothing for taking the destinations back to change in either's
/// rules: the next launch saves the active policy without the runtime and
/// keeps the pending one exactly as it was, then starts.
#[test]
fn a_launch_clears_an_interrupted_install_and_keeps_its_pending_policy() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let current = lab
        .engine
        .policy(&lab.name)
        .unwrap()
        .snapshot
        .inputs
        .enclos_version;
    let (older, pending) = interrupted_with_pending(&lab, &current);
    let end = done(
        lab.engine
            .exec(
                &alice(),
                &lab.name,
                vec!["/usr/bin/true".into()],
                Confirm::Yes,
            )
            .unwrap(),
    );
    assert_eq!(end.exit, 0);
    let after = lab.engine.policy(&lab.name).unwrap();
    assert!(after.snapshot.inputs.adapter.is_none());
    assert_eq!(after.snapshot.policy, older.policy, "no rule changed");
    let (_, kept) = lab.engine.state.pending_policy(&lab.name).unwrap().unwrap();
    assert_eq!(kept.id, pending.id, "the pending policy is kept as it was");
    assert_eq!(lab.runtime(), None);
}

/// With a pending policy that taking the destinations back would resolve
/// again (an older enclos resolved it, with the same rules), saving fails:
/// the active and the pending policies are worked out first and saved in
/// one transaction, so neither changes, and nothing starts. Once saving
/// works, the launch saves both and starts.
#[test]
fn a_failed_save_while_revoking_an_interrupted_install_changes_neither_policy() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let (older, pending) = interrupted_with_pending(&lab, "0.0.1");
    let held = lab.engine.policy(&lab.name).unwrap();
    assert_eq!(held.snapshot.id, older.id);
    let db = rusqlite::Connection::open(lab.engine.layout.state_db()).unwrap();
    db.execute_batch(
        "CREATE TRIGGER refuse_policy BEFORE INSERT ON policy_versions
         BEGIN SELECT RAISE(ABORT, 'injected policy save failure'); END;",
    )
    .unwrap();
    let err = lab
        .engine
        .exec(
            &alice(),
            &lab.name,
            vec!["/usr/bin/true".into()],
            Confirm::Yes,
        )
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("injected policy save failure"), "{said}");
    let after = lab.engine.policy(&lab.name).unwrap();
    assert_eq!(after.version.version, held.version.version);
    assert_eq!(after.snapshot.id, older.id);
    let (_, still) = lab.engine.state.pending_policy(&lab.name).unwrap().unwrap();
    assert_eq!(
        still.id, pending.id,
        "the pending policy was not saved alone"
    );

    db.execute_batch("DROP TRIGGER refuse_policy;").unwrap();
    let end = done(
        lab.engine
            .exec(
                &alice(),
                &lab.name,
                vec!["/usr/bin/true".into()],
                Confirm::Yes,
            )
            .unwrap(),
    );
    assert_eq!(end.exit, 0);
    let after = lab.engine.policy(&lab.name).unwrap();
    assert!(after.snapshot.inputs.adapter.is_none());
    let (_, again) = lab.engine.state.pending_policy(&lab.name).unwrap().unwrap();
    assert_ne!(again.id, pending.id);
    assert_eq!(again.policy, pending.policy, "no pending rule changed");
}

/// Every install, not only a fresh one, needs its receipt: a reinstall, and
/// a first install into a home that already has `~/.openclaw`, whose
/// session exits 0 without enclos's install script running, records
/// nothing new. Neither creates settings or a record.
#[test]
fn every_install_needs_its_receipt_whatever_its_settings() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let wrapper = || {
        let mut ops = crate::engine::runtime::FreshInstallOps::real();
        ops.installer_command = Some(Box::new(|_| {
            SandboxCommand::from_words(&["/bin/sh", "-c", "exit 0"])
        }));
        ops
    };
    // A first install into a home with settings already there.
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    std::fs::create_dir(lab.home.join(".openclaw")).unwrap();
    std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut wrapper())
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot tell whether the installer ran"),
        "{err}"
    );
    assert_eq!(lab.runtime(), None);
    assert!(!lab.allows("registry.npmjs.org"));
    assert!(!lab.engine.fresh_install_record(&lab.name).exists());
    assert!(
        lab.engine
            .layout
            .sandbox_dir(lab.name.as_str())
            .join("install-in-progress")
            .is_file(),
        "missing receipt on first install must preserve marker"
    );
    let expected = crate::engine::interrupted_install_guidance(&lab.name, RuntimeKind::OpenClaw);
    let blocked = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
        .unwrap_err();
    assert!(blocked.to_string().contains(&expected), "{blocked}");

    // A reinstall in a separate clean sandbox: the runtime stays recorded,
    // under its destinations, and the missing-receipt wrapper preserves the
    // marker so later installs stop with guidance.
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    std::fs::create_dir(lab.home.join(".openclaw")).unwrap();
    std::fs::write(lab.home.join(".openclaw/openclaw.json"), "{}").unwrap();
    let end = done(
        lab.engine
            .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.installed);
    let audits = lab.audit().matches("runtime installed").count();
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut wrapper())
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot tell whether the installer ran"),
        "{err}"
    );
    assert_eq!(lab.runtime(), Some(RuntimeKind::OpenClaw));
    assert!(lab.allows("registry.npmjs.org"));
    assert_eq!(lab.audit().matches("runtime installed").count(), audits);
    assert_eq!(
        std::fs::read_to_string(lab.home.join(".openclaw/openclaw.json")).unwrap(),
        "{}"
    );
    assert!(
        lab.engine
            .layout
            .sandbox_dir(lab.name.as_str())
            .join("install-in-progress")
            .is_file(),
        "missing receipt on reinstall must preserve marker"
    );
    let blocked = lab
        .engine
        .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
        .unwrap_err();
    assert!(blocked.to_string().contains(&expected), "{blocked}");
}

/// The receipt is written without replacing anything: a plain file already
/// at its name, put there before the installer exited, makes the write,
/// and so the install's command, fail (exit 2, `set -C`); nothing is
/// recorded, and that file is kept byte for byte.
#[test]
fn a_receipt_is_written_without_replacing_what_is_at_its_name() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.installer_command = Some(Box::new(|command| {
        let shown = command.shown();
        let at = shown.find(".enclos-installer-").expect("a receipt");
        let file: String = shown[at..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
            .collect();
        // Another writer puts its own file there first; then enclos's
        // script runs as it would.
        let (script, reads) = command.into_parts();
        let mut words: Vec<std::ffi::OsString> = vec![
            "/bin/sh".into(),
            "-c".into(),
            format!("printf 'theirs\\n' > \"$HOME\"/{file} && exec \"$@\"").into(),
            "sh".into(),
        ];
        words.extend(script);
        SandboxCommand::new(words).reading(reads)
    }));
    let end = done(
        lab.engine
            .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
            .unwrap(),
    );
    drop(ops);
    assert!(!end.installed);
    assert_ne!(end.end.exit, 0);
    // The installer itself ran to its end before the write failed.
    assert!(lab.home.join(".local/share/openclaw/bin/openclaw").exists());
    let receipts = installer_receipts(&lab.home);
    assert_eq!(receipts.len(), 1, "{receipts:?}");
    assert_eq!(
        std::fs::read_to_string(lab.home.join(&receipts[0])).unwrap(),
        "theirs\n"
    );
    assert_eq!(lab.runtime(), None);
    assert!(!lab.allows("registry.npmjs.org"));
}

/// A fresh-install record that is a link, to a `created` record of this
/// instance and runtime or anything else, is never followed: the install
/// refuses it, and the link and what it points to stay.
#[test]
fn a_record_that_is_a_link_is_refused_and_kept() {
    use crate::engine::runtime::FreshInstallPhase;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("record");
    let bytes = fresh_record(&lab, RuntimeKind::OpenClaw, FreshInstallPhase::Created);
    std::fs::write(&target, &bytes).unwrap();
    std::os::unix::fs::symlink(&target, &record).unwrap();
    let before = lab.engine.policy(&lab.name).unwrap().version.version;
    for confirm in [Confirm::DryRun, Confirm::Yes] {
        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, confirm)
            .unwrap_err();
        assert!(err.to_string().contains("it is a link"), "{err}");
    }
    assert!(record.is_symlink());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), bytes);
    assert!(!lab.home.join(".openclaw").exists());
    assert_nothing_installed(&lab, before);
}

/// Entries an attempt that did not finish left beside the record, while
/// replacing or removing it, make every install that reads the record
/// refuse, kept as they are, until a person removes them.
#[test]
fn entries_left_beside_the_record_are_refused_and_kept() {
    use crate::engine::runtime::FreshInstallPhase;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let dir = lab.engine.layout.sandbox_dir("home");
    let left = dir.join("fresh-install-init.attempt-1.intent");
    let bytes = fresh_record(&lab, RuntimeKind::OpenClaw, FreshInstallPhase::Intent);
    std::fs::write(&left, &bytes).unwrap();
    let before = lab.engine.policy(&lab.name).unwrap().version.version;
    for confirm in [Confirm::DryRun, Confirm::Yes] {
        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, confirm)
            .unwrap_err();
        let said = err.to_string();
        assert!(
            said.contains("fresh-install-init.attempt-1.intent"),
            "{said}"
        );
        assert!(said.contains("They are kept as they are"), "{said}");
    }
    assert_eq!(std::fs::read_to_string(&left).unwrap(), bytes);
    assert!(!lab.home.join(".openclaw").exists());
    assert_nothing_installed(&lab, before);

    std::fs::remove_file(&left).unwrap();
    assert!(
        done(
            lab.engine
                .install_runtime_with(&alice(), &lab.name, &runtime, Confirm::Yes)
                .unwrap()
        )
        .installed
    );
}

/// Another writer replaces the `intent` record between enclos writing it
/// and recording `created`: enclos takes aside what is there, finds it is
/// not its own, puts it back, and keeps it byte for byte; it does not
/// overwrite or remove it, and cannot show what it created.
#[test]
fn a_record_replaced_before_created_is_recorded_is_kept() {
    use crate::engine::runtime::FreshStep;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    let before = lab.engine.policy(&lab.name).unwrap().version.version;
    let at = record.clone();
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.fresh_step = Some(Box::new(move |step, _| {
        if step == FreshStep::RecordClaim {
            std::fs::remove_file(&at)?;
            std::fs::write(&at, "theirs\n")?;
        }
        Ok(())
    }));
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    drop(ops);
    let said = err.to_string();
    assert!(said.contains("is not the one enclos wrote"), "{said}");
    assert!(said.contains("cannot show what it created"), "{said}");
    assert_eq!(std::fs::read_to_string(&record).unwrap(), "theirs\n");
    assert!(
        record_leftovers(&lab).is_empty(),
        "{:?}",
        record_leftovers(&lab)
    );
    assert_nothing_installed(&lab, before);
}

/// Stand-in adapter for `enclos runtime update` tests: runs a shell script
/// as its updater and reads/reports a version through `version_command`.
/// An empty `update_script` or `version_script` creates a command with no
/// program, so tests can exercise a session startup failure.
struct UpdatingRuntime {
    inner: TestRuntime,
    update_script: String,
    version_script: String,
}

impl RuntimeAdapter for UpdatingRuntime {
    fn kind(&self) -> RuntimeKind {
        RuntimeKind::Hermes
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
    fn update(&self) -> crate::runtime::RuntimeUpdate {
        crate::runtime::RuntimeUpdate {
            installer: false,
            commands: if self.update_script.is_empty() {
                vec![SandboxCommand::new(Vec::new())]
            } else {
                vec![SandboxCommand::new(vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    self.update_script.clone().into(),
                ])]
            },
        }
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
        if self.version_script.is_empty() {
            return Some(SandboxCommand::new(Vec::new()));
        }
        Some(SandboxCommand::new(vec![
            "/bin/sh".into(),
            "-c".into(),
            self.version_script.clone().into(),
            "sh".into(),
            report.into(),
        ]))
    }
    fn reported_version(&self, text: &str) -> std::result::Result<String, String> {
        let v = text.trim();
        if v.is_empty() {
            Err("printed no version".into())
        } else {
            Ok(v.to_owned())
        }
    }
}

#[test]
fn a_runtime_update_dry_run_lists_steps_in_order_and_changes_nothing() {
    use crate::model::sandbox::SandboxState;
    use crate::runtime::ServiceName;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(Rc::clone(&fake))));
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    let audit_before = lab.audit();

    // The sandbox a `runtime install` leaves: recorded running, with no
    // service installed. Before F2 the plan called it stopped; it is not.
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
    assert!(!lab.engine.has_services(&lab.name).unwrap());
    let Planned::DryRun(uninstalled_plan) = lab
        .engine
        .update_runtime(&alice(), &lab.name, Confirm::DryRun)
        .unwrap()
    else {
        panic!("dry run did not return DryRun");
    };
    assert_eq!(uninstalled_plan.changes.len(), 4);
    assert!(
        uninstalled_plan.changes[0].contains("end the sessions of sandbox"),
        "{:?}",
        uninstalled_plan.changes
    );
    assert!(
        uninstalled_plan.changes[0].ends_with("it runs with none installed"),
        "{:?}",
        uninstalled_plan.changes
    );
    assert!(uninstalled_plan.changes[1].contains("run the hermes updater"));
    assert!(uninstalled_plan.changes[2].contains("record the version hermes then reports"));
    assert!(
        uninstalled_plan.changes[3].ends_with("running with no service installed"),
        "{:?}",
        uninstalled_plan.changes
    );
    assert_eq!(lab.audit(), audit_before);

    // Running sandbox: stops services, runs updater, records version, starts services again.
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    fake.seed(gateway.as_str());
    let Planned::DryRun(running_plan) = lab
        .engine
        .update_runtime(&alice(), &lab.name, Confirm::DryRun)
        .unwrap()
    else {
        panic!("dry run did not return DryRun");
    };
    assert_eq!(running_plan.changes.len(), 4);
    assert!(running_plan.changes[0].contains("stop the services of sandbox"));
    assert!(running_plan.changes[1].contains("run the hermes updater"));
    assert!(running_plan.changes[2].contains("record the version hermes then reports"));
    assert!(running_plan.changes[3].contains("start the services of sandbox"));
    assert_eq!(lab.audit(), audit_before);
}

#[test]
fn a_running_sandbox_whose_updater_session_cannot_start_keeps_its_services() {
    use crate::model::sandbox::SandboxState;
    use crate::runtime::ServiceName;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(Rc::clone(&fake))));
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    // A running sandbox with its services actually started, as `sandbox start`
    // leaves it.
    lab.engine.start_sandbox(&alice(), &lab.name).unwrap();
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
    assert!(
        lab.engine.has_services(&lab.name).unwrap(),
        "started: {:?}",
        fake.started.borrow()
    );
    fake.stopped.borrow_mut().clear();
    // `started` is not cleared: it is what `has_services` reads, so clearing
    // it would tell the update the sandbox had nothing installed. The stop in
    // step 6 removes these units, so a start afterwards is a real one.

    // The updater has no program, so its session cannot start. The sandbox
    // must stay recorded as running so its services can be restored.
    let rt = UpdatingRuntime {
        inner: TestRuntime::new(lab._dir.path(), INSTALLS),
        update_script: String::new(),
        version_script: "printf '9.9.9\\n' > \"$1\"".into(),
    };
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    assert!(err.to_string().contains("no command to run"), "{err}");

    // The updater failing is not the sandbox failing: it was running before
    // the update and step 9 starts its services again (ADR 0074).
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
    assert!(
        lab.engine.has_services(&lab.name).unwrap(),
        "its services were installed and started again"
    );
    assert!(
        fake.stopped.borrow().contains(&gateway),
        "step 6 stopped it: {:?}",
        fake.stopped.borrow()
    );
    assert!(
        fake.started.borrow().iter().any(|u| u.label == gateway),
        "started: {:?}",
        fake.started.borrow()
    );
    let audit = lab.audit();
    // The run is accounted for even though it never reached step 10.
    let row = audit
        .rsplit("runtime update Some(Finished")
        .next()
        .unwrap_or_default();
    assert!(audit.contains("runtime update Some(Finished"), "{audit}");
    assert!(row.contains("Failed"), "{audit}");
}

#[test]
fn a_running_sandbox_whose_version_probe_cannot_start_keeps_its_services() {
    use crate::engine::ServicesAfter;
    use crate::model::sandbox::SandboxState;
    use crate::runtime::ServiceName;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(Rc::clone(&fake))));
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    lab.engine.start_sandbox(&alice(), &lab.name).unwrap();
    assert!(lab.engine.has_services(&lab.name).unwrap());
    fake.stopped.borrow_mut().clear();

    // Step 8's probe cannot start (F1 path (b)): the update succeeded but the
    // version is unreadable. Before the fix this recorded `Failed`, so the
    // services were not started and the command said the sandbox was stopped.
    let rt = UpdatingRuntime {
        inner: TestRuntime::new(lab._dir.path(), INSTALLS),
        update_script: "echo 'probe: updating'".into(),
        version_script: String::new(),
    };
    let end = done(
        lab.engine
            .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.succeeded);
    assert!(
        matches!(&end.after, Some(Err(why)) if why.contains("no command to run")),
        "after: {:?}",
        end.after
    );
    assert_eq!(end.services, ServicesAfter::StartedAgain);
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
    assert!(
        fake.stopped.borrow().contains(&gateway),
        "step 6 stopped it: {:?}",
        fake.stopped.borrow()
    );
    assert!(
        fake.started.borrow().iter().any(|u| u.label == gateway),
        "started: {:?}",
        fake.started.borrow()
    );
}

/// The `runtime update` audit entries for `lab`'s sandbox, oldest first:
/// `Some((result, message))` when finished, `None` when still unfinished.
fn runtime_update_rows(lab: &Lab) -> Vec<Option<(AuditResult, String)>> {
    let target = format!("{} {}", lab.name, RuntimeKind::Hermes);
    lab.engine
        .audit(None)
        .unwrap()
        .into_iter()
        .filter(|e| {
            e.intent.command == "runtime update" && e.intent.target.as_deref() == Some(&target)
        })
        .map(|e| e.finished.map(|f| (f.outcome.result, f.outcome.message)))
        .collect()
}

/// Makes the sandbox's record say `state` as the version record lands. That
/// is after step 8 and before step 9 of an update, the one point between
/// them that no hook of the update reaches: every enclos read of the record
/// after it then sees `state`. A value no state is spelled with makes that
/// read fail.
fn change_record_when_version_lands(lab: &Lab, state: &str) {
    let conn = rusqlite::Connection::open(lab.engine.layout.state_db()).unwrap();
    for (event, when) in [("INSERT", "insert"), ("UPDATE", "update")] {
        conn.execute_batch(&format!(
            "CREATE TRIGGER change_record_on_version_{when} AFTER {event} ON runtime_versions
             BEGIN UPDATE sandboxes SET state = '{state}' WHERE name = NEW.sandbox; END;"
        ))
        .unwrap();
    }
}

/// A running sandbox with its services started, as `sandbox start` leaves
/// it, and an updater that succeeds and reports 9.9.9.
fn running_lab_with_services_and_updater(
    fake: &std::rc::Rc<crate::service::fake::FakeServices>,
) -> (Lab, UpdatingRuntime) {
    use crate::model::sandbox::SandboxState;
    let lab = Lab::with_services(Some(Box::new(std::rc::Rc::clone(fake))));
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    lab.engine.start_sandbox(&alice(), &lab.name).unwrap();
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
    assert!(
        lab.engine.has_services(&lab.name).unwrap(),
        "started: {:?}",
        fake.started.borrow()
    );
    fake.stopped.borrow_mut().clear();
    let rt = UpdatingRuntime {
        inner: TestRuntime::new(lab._dir.path(), INSTALLS),
        update_script: "echo 'probe: updating'".into(),
        version_script: "printf '9.9.9\\n' > \"$1\"".into(),
    };
    (lab, rt)
}

#[test]
fn a_failed_step_nine_record_read_writes_exactly_one_failed_audit_row() {
    use crate::runtime::ServiceName;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();

    // The version is recorded in step 8, then the record is unreadable when
    // step 9 reads it: the updater and the version record both succeeded.
    change_record_when_version_lands(&lab, "corrupt");
    let before = runtime_update_rows(&lab);
    let why =
        step_nine_failed(
            lab.engine
                .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes),
        );
    assert!(
        why.starts_with("its services were left as they were (")
            && why.contains("unknown sandbox state"),
        "{why}"
    );

    // Exactly one row for the run, failed, saying what step 9 said. Nothing
    // was stopped or started after the failed read.
    one_failed_row_saying(&lab, &before, &why);
    assert!(!fake.started.borrow().iter().any(|u| u.label == gateway));
}

/// What a `runtime update` whose step 9 failed returned: the run itself
/// ended (step 8 recorded 9.9.9), with step 9's failure said beside it, the
/// services not known to be as planned (ADR 0074). Returns that failure.
fn step_nine_failed(ended: crate::error::Result<Planned<crate::engine::UpdateEnd>>) -> String {
    let end = done(ended.unwrap());
    assert!(end.succeeded && end.updated, "{end:?}");
    assert_eq!(
        end.after.as_ref().unwrap().as_ref().unwrap().to_string(),
        "9.9.9"
    );
    assert_eq!(
        end.services,
        crate::engine::ServicesAfter::NotReconciled,
        "{end:?}"
    );
    assert!(end.unrecorded.is_none(), "{end:?}");
    end.services_error.expect("step 9's failure is said")
}

/// Exactly one `runtime update` row more than `before`, finished and
/// failed, saying the version step 8 recorded and ending with `why`, step
/// 9's failure.
fn one_failed_row_saying(lab: &Lab, before: &[Option<(AuditResult, String)>], why: &str) {
    let after = runtime_update_rows(lab);
    assert_eq!(after.len(), before.len() + 1, "{after:?}");
    let (result, message) = after
        .last()
        .unwrap()
        .as_ref()
        .unwrap_or_else(|| panic!("expected finished audit row: {after:?}"));
    assert_eq!(*result, AuditResult::Failed, "{after:?}");
    assert!(message.contains("to 9.9.9"), "{message}");
    assert!(message.ends_with(&format!("; {why}")), "{message}");
}

#[test]
fn a_failed_step_nine_start_writes_exactly_one_failed_audit_row() {
    use crate::runtime::ServiceName;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();

    // Steps 6 to 8 start nothing, so the refusal first meets the restart
    // at step 9.
    *fake.refuse.borrow_mut() = Some(gateway.as_str().to_owned());
    let before = runtime_update_rows(&lab);
    let why =
        step_nine_failed(
            lab.engine
                .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes),
        );
    assert!(
        why.starts_with("its services were not started again (")
            && why.contains(&format!("refused {gateway}"))
            && why.ends_with(')'),
        "{why}"
    );

    one_failed_row_saying(&lab, &before, &why);
}

#[test]
fn a_failed_step_nine_session_end_writes_exactly_one_failed_audit_row() {
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    // The holder is the one installed unit `has_services` leaves out, so it
    // can stand in for the service that step 9 fails to stop without making
    // steps 7 and 8 start the proxy differently from a stopped sandbox.
    let holder = lab.engine.label(&lab.name, Unit::Holder).unwrap();
    fake.seed(holder.as_str());

    // Step 6 stops the holder. It is put back as installed, and its next stop
    // refused, so the stop that fails is step 9's, which runs because the
    // sandbox reads as stopped by then.
    let (fake_again, held) = (Rc::clone(&fake), holder.clone());
    *fake.on_stop.borrow_mut() = Some(Box::new(move |l| {
        if *l == held {
            fake_again.seed(held.as_str());
            *fake_again.refuse_stop.borrow_mut() = Some(held.as_str().to_owned());
        }
    }));
    change_record_when_version_lands(&lab, "stopped");
    let before = runtime_update_rows(&lab);
    let why =
        step_nine_failed(
            lab.engine
                .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes),
        );
    assert!(
        why.starts_with("its sessions were not ended (")
            && why.contains(&format!("would not stop {holder}"))
            && why.ends_with(')'),
        "{why}"
    );

    one_failed_row_saying(&lab, &before, &why);
}

/// Step 6 failing part way: the proxy, removed last, refuses to stop after the gateway was stopped. The updater must not
/// run, the sandbox gets back the services it had, and the run has its one
/// failed audit row.
#[test]
fn a_step_six_stop_that_fails_part_way_puts_the_stopped_services_back() {
    use crate::model::sandbox::SandboxState;
    use crate::runtime::ServiceName;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    let proxy = lab.engine.label(&lab.name, Unit::Proxy).unwrap();
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    assert!(installed_before.contains(&gateway), "{installed_before:?}");
    assert_eq!(installed_before.last(), Some(&proxy), "the proxy goes last");
    let units = |fake: &FakeServices| {
        let mut units = fake.started.borrow().clone();
        units.sort_by(|a, b| a.label.cmp(&b.label));
        units
    };
    let units_before = units(&fake);
    let policy_before = lab.engine.policy(&lab.name).unwrap().version.version;

    // The proxy does not stop the first time it is asked, as a unit that
    // did not stop in time; asked again, as `sandbox start` asks, it does.
    *fake.refuse_stop.borrow_mut() = Some(proxy.as_str().to_owned());
    *fake.refuse_stop_once.borrow_mut() = true;
    let rows_before = runtime_update_rows(&lab);
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    assert!(err.to_string().contains("would not stop"), "{err}");
    assert!(
        fake.stopped.borrow().contains(&gateway),
        "step 6 stopped the gateway before the proxy refused: {:?}",
        fake.stopped.borrow()
    );

    // The updater never ran.
    let log = std::fs::read_to_string(lab.engine.update_log(&lab.name)).unwrap_or_default();
    assert!(!log.contains("probe: updating"), "{log}");

    // The sandbox is as it was: running, with the same services installed.
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        installed_before,
        "started: {:?}",
        fake.started.borrow()
    );
    // Installed as they were: the same programs, arguments, environment
    // and logs, under the same active policy.
    assert_eq!(units(&fake), units_before);
    let active = lab.engine.policy(&lab.name).unwrap();
    assert_eq!(active.version.version, policy_before);
    assert!(active.pending.is_none());

    // One failed row for the run, naming the stop that failed.
    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows
        .last()
        .unwrap()
        .as_ref()
        .unwrap_or_else(|| panic!("expected finished audit row: {rows:?}"));
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(message.contains("would not stop"), "{message}");
}

/// The same step-6 failure with a proxy that refuses every stop and still
/// runs: the gateway step 6 removed is installed again, and the proxy is
/// not asked to stop again, so it runs on uninterrupted and its refusal
/// keeps nothing from being put back. The error and the audit row say the
/// gateway is back and the proxy may still be stopping.
#[test]
fn a_step_six_stop_refused_for_good_puts_back_what_it_removed_and_leaves_the_proxy_running() {
    use crate::model::sandbox::SandboxState;
    use crate::runtime::ServiceName;
    use crate::service::fake::FakeServices;
    use crate::service::{RunState, ServiceManager};
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    let proxy = lab.engine.label(&lab.name, Unit::Proxy).unwrap();
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    assert_eq!(installed_before, [gateway.clone(), proxy.clone()]);
    let unit_of = |fake: &FakeServices, label: &crate::service::ServiceLabel| {
        fake.started
            .borrow()
            .iter()
            .find(|u| u.label == *label)
            .cloned()
    };
    let gateway_before = unit_of(&fake, &gateway).unwrap();
    let proxy_before = unit_of(&fake, &proxy).unwrap();
    // Every stop of the proxy is refused: a second one, by the put-back,
    // would keep the gateway from being installed again.
    *fake.refuse_stop.borrow_mut() = Some(proxy.as_str().to_owned());
    let starts_before = entries_of(&lab, "sandbox start");
    let rows_before = runtime_update_rows(&lab);
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.refuse_stop.borrow_mut().take();
    let said = err.to_string();
    assert!(said.contains("did not run"), "{said}");
    assert!(said.contains("would not stop"), "{said}");
    assert!(
        said.contains(&format!(
            "The services it was stopping were installed again ({gateway}) and the service manager was asked to start them"
        )),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "The service manager reports {proxy} running, but may still be ending it after the stop that failed: if it stops, `enclos sandbox start {}` starts it again.",
            lab.name
        )),
        "{said}"
    );
    assert!(!said.contains("not started again"), "{said}");
    // Still the service manager's failure, as its exit code says.
    assert_eq!(err.exit_code(), crate::error::exit::ERROR, "{said}");

    // The gateway is back as it was; the proxy was asked one stop, step
    // 6's, and runs as it did: its unit was never removed or replaced.
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        installed_before
    );
    assert_eq!(unit_of(&fake, &gateway).unwrap(), gateway_before);
    assert_eq!(unit_of(&fake, &proxy).unwrap(), proxy_before);
    assert!(!fake.stopped_by_hand(&proxy).unwrap(), "the proxy runs");
    assert_eq!(fake.run_state(&proxy).unwrap(), RunState::Runs);
    assert_eq!(entries_of(&lab, "sandbox start"), starts_before + 1);
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
    // The one removal the put-back asked for is none: the proxy is not in
    // a "services remove" entry after step 6's.
    let removes: Vec<String> = lab
        .engine
        .audit(None)
        .unwrap()
        .into_iter()
        .filter(|e| e.intent.command == "services remove")
        .filter_map(|e| e.finished.map(|f| f.outcome.message))
        .collect();
    assert_eq!(
        removes.last().unwrap(),
        &format!("removing {gateway}, {proxy} for runtime update"),
        "{removes:?}"
    );

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(message.contains("the updater did not run"), "{message}");
    assert!(
        message.ends_with(&format!(
            "; installed {gateway} again; {proxy} may still be stopping"
        )),
        "{message}"
    );
}

/// A step-6 failure whose services were put back says so, and names the
/// version that stays recorded, which it keeps.
#[test]
fn a_step_six_stop_failure_names_the_version_that_stays_recorded() {
    use crate::model::runtime::RuntimeVersion;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let v_before = RuntimeVersion::new("0.23.1").unwrap();
    let lock = lab.engine.state.lock().unwrap();
    lab.engine
        .state
        .put_runtime_version(
            &lock,
            &lab.name,
            RuntimeKind::Hermes,
            &v_before,
            crate::model::now(),
        )
        .unwrap();
    drop(lock);
    let proxy = lab.engine.label(&lab.name, Unit::Proxy).unwrap();
    *fake.refuse_stop.borrow_mut() = Some(proxy.as_str().to_owned());
    *fake.refuse_stop_once.borrow_mut() = true;
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("did not run"), "{said}");
    assert!(said.contains("Hermes 0.23.1 stays recorded"), "{said}");
    assert!(
        said.contains("The services it was stopping were installed again"),
        "{said}"
    );
    assert!(!said.contains("running again"), "{said}");
    assert!(!said.contains("not started again"), "{said}");
    assert!(
        said.contains(&format!("`enclos runtime update {}` again", lab.name)),
        "{said}"
    );
    let recorded = lab.engine.state.runtime_version(&lab.name).unwrap();
    assert_eq!(recorded, Some((RuntimeKind::Hermes, v_before)));
}

/// How many audit entries `command` has, finished or not.
fn entries_of(lab: &Lab, command: &str) -> usize {
    lab.engine
        .audit(None)
        .unwrap()
        .iter()
        .filter(|e| e.intent.command == command)
        .count()
}

/// A `sandbox start` that ran while step 6
/// removed the services installed them again, so step 6 stops there
/// (`StartedWhileStopping`). Those services are that start's: the failed
/// update leaves them as they are, with no second start of its own that
/// would remove them and install them again.
#[test]
fn a_step_six_stop_overtaken_by_a_start_leaves_that_start_alone() {
    use crate::model::sandbox::SandboxState;
    use crate::runtime::ServiceName;
    use crate::service::ServiceLabel;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    let proxy = lab.engine.label(&lab.name, Unit::Proxy).unwrap();
    // A session is open, so step 6 takes the lock to end it, and finds the
    // services there again.
    super::sandbox::put(
        &lab.engine,
        &super::sandbox::session_of(&lab.engine, &lab.name, super::sandbox::gone_process()),
    );
    // Once the proxy, removed last, is gone, and before step 6 takes the
    // lock, a start installs the services again.
    let services = Rc::clone(&fake);
    let again = gateway.as_str().to_owned();
    *fake.on_stop.borrow_mut() = Some(Box::new(move |label: &ServiceLabel| {
        if *label == proxy {
            services.seed(&again);
        }
    }));
    let starts_before = entries_of(&lab, "sandbox start");
    let rows_before = runtime_update_rows(&lab);
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_stop.borrow_mut().take();
    assert!(
        matches!(err.root(), Error::StartedWhileStopping { .. }),
        "{err:?}"
    );
    let said = err.to_string();
    assert!(said.contains("did not run"), "{said}");
    assert!(!said.contains("running again"), "{said}");
    assert!(!said.contains("not started again"), "{said}");

    // What the start installed stays, untouched: no stop after step 6's,
    // no start of the update's own.
    let stopped = fake.stopped.borrow().clone();
    assert_eq!(
        stopped.iter().filter(|l| **l == gateway).count(),
        1,
        "{stopped:?}"
    );
    assert_eq!(entries_of(&lab, "sandbox start"), starts_before);
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        std::slice::from_ref(&gateway)
    );
    let seeded = fake.started.borrow();
    let unit = seeded.iter().find(|u| u.label == gateway).unwrap();
    assert!(unit.args.is_empty(), "replaced: {unit:?}");
    drop(seeded);
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
    let log = std::fs::read_to_string(lab.engine.update_log(&lab.name)).unwrap_or_default();
    assert!(!log.contains("probe: updating"), "{log}");

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(message.contains("the updater did not run"), "{message}");
    assert!(!message.contains("not started again"), "{message}");
}

/// Step 6 fails before it stops any service
/// (the first service it asks refuses). Nothing was stopped, so nothing is
/// started again: the services stay installed as they were, and nothing
/// says they need `sandbox start`.
#[test]
fn a_step_six_stop_that_stopped_nothing_starts_nothing_again() {
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    let units_before = fake.started.borrow().clone();
    *fake.refuse_stop.borrow_mut() = Some(installed_before[0].as_str().to_owned());
    let starts_before = entries_of(&lab, "sandbox start");
    let rows_before = runtime_update_rows(&lab);
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("would not stop"), "{said}");
    assert!(said.contains("did not run"), "{said}");
    // The manager was asked to stop the first, and reports it running: that
    // is all that is known, and the person is told how to start it should
    // the stop yet finish.
    assert!(
        said.contains("stopped none of its services as far as the service manager reports"),
        "{said}"
    );
    let first = &installed_before[0];
    assert!(
        said.contains(&format!(
            "reports {first} running, but may still be ending it after the stop that failed: if it stops, `enclos sandbox start {}` starts it again",
            lab.name
        )),
        "{said}"
    );
    assert!(!said.contains("not started again"), "{said}");
    assert!(!said.contains("running again"), "{said}");

    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(*fake.started.borrow(), units_before);
    assert_eq!(entries_of(&lab, "sandbox start"), starts_before);
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        installed_before
    );

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(message.contains("the updater did not run"), "{message}");
    assert!(
        message.contains(&format!("; {first} may still be stopping")),
        "{message}"
    );
    assert!(!message.contains("not started again"), "{message}");
}

/// The same with a damaged audit log, which step 6 checks before it
/// removes anything: no service is stopped, and none is started again (a
/// start would fail at the same check and say the services need starting).
#[test]
fn a_step_six_refused_by_a_damaged_audit_log_starts_nothing_again() {
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    let units_before = fake.started.borrow().clone();
    let path = lab.engine.layout.audit_log();
    let text = std::fs::read_to_string(&path).unwrap();
    let damaged = text.replacen("\"init\"", "\"edited\"", 1);
    assert_ne!(damaged, text);
    std::fs::write(&path, &damaged).unwrap();

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("is damaged"), "{said}");
    assert!(said.contains("did not run"), "{said}");
    // No stop was asked of the manager, so nothing is hedged.
    assert!(
        said.contains("The update stopped none of its services."),
        "{said}"
    );
    assert!(!said.contains("may still be ending"), "{said}");
    assert!(!said.contains("not started again"), "{said}");
    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(*fake.started.borrow(), units_before);
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        installed_before
    );
}

/// After a step-6 stop that failed part way,
/// the sandbox's record cannot be read. Its state is not guessed: no start
/// is tried on it, its services are left as they are, and the error and the
/// audit row say so, as step 9 does when it cannot read the record.
#[test]
fn a_step_six_failure_with_an_unreadable_record_leaves_the_services_as_they_are() {
    use crate::runtime::ServiceName;
    use crate::service::ServiceLabel;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    let proxy = lab.engine.label(&lab.name, Unit::Proxy).unwrap();
    // The gateway is removed, then the record becomes unreadable, then the
    // proxy refuses to stop.
    let db = lab.engine.layout.state_db();
    let sandbox = lab.name.to_string();
    let removed = gateway.clone();
    *fake.on_stop.borrow_mut() = Some(Box::new(move |label: &ServiceLabel| {
        if *label == removed {
            rusqlite::Connection::open(&db)
                .unwrap()
                .execute(
                    "UPDATE sandboxes SET state = 'corrupt' WHERE name = ?1",
                    [&sandbox],
                )
                .unwrap();
        }
    }));
    *fake.refuse_stop.borrow_mut() = Some(proxy.as_str().to_owned());
    let rows_before = runtime_update_rows(&lab);
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_stop.borrow_mut().take();
    let said = err.to_string();
    assert!(said.contains("would not stop"), "{said}");
    assert!(said.contains("did not run"), "{said}");
    assert!(said.contains("left as they were"), "{said}");
    assert!(!said.contains("not started again"), "{said}");
    assert!(!said.contains("running again"), "{said}");
    // No start was tried: the gateway, removed once by step 6, stays
    // removed.
    assert!(
        !fake.started.borrow().iter().any(|u| u.label == gateway),
        "{:?}",
        fake.started.borrow()
    );
    let stopped = fake.stopped.borrow().clone();
    assert_eq!(
        stopped.iter().filter(|l| **l == gateway).count(),
        1,
        "{stopped:?}"
    );

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(message.contains("the updater did not run"), "{message}");
    assert!(
        message.contains("its services were left as they were"),
        "{message}"
    );
    assert!(!message.contains("not started again"), "{message}");
}

/// Step 6 stops the first service, then
/// cannot remove its unit (`disable` or the unit file's removal failing
/// after `systemctl stop`, the job file's after launchd's `bootout`). Every
/// service is still installed, yet one no longer runs: that is not "not
/// stopped". The services are started again, as `sandbox start` starts
/// them, which removes the stopped unit first and works this time.
#[test]
fn a_step_six_stop_that_left_a_stopped_service_installed_starts_it_again() {
    use crate::model::sandbox::SandboxState;
    use crate::service::ServiceManager;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    let first = installed_before[0].clone();
    *fake.strand.borrow_mut() = Some(first.as_str().to_owned());
    *fake.strand_once.borrow_mut() = true;
    let starts_before = entries_of(&lab, "sandbox start");
    let rows_before = runtime_update_rows(&lab);
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("could not remove its unit file"), "{said}");
    assert!(said.contains("did not run"), "{said}");
    assert!(!said.contains("were not stopped"), "{said}");
    assert!(
        said.contains(&format!(
            "The services it was stopping were installed again ({first}) and the service manager was asked to start them"
        )),
        "{said}"
    );
    assert!(!said.contains("running again"), "{said}");
    assert!(!said.contains("not started again"), "{said}");

    // Started again: one `sandbox start`, every service installed and none
    // left stopped.
    assert_eq!(entries_of(&lab, "sandbox start"), starts_before + 1);
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        installed_before
    );
    for label in &installed_before {
        assert!(
            !fake.stopped_by_hand(label).unwrap(),
            "{label} stays stopped"
        );
    }
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
    let log = std::fs::read_to_string(lab.engine.update_log(&lab.name)).unwrap_or_default();
    assert!(!log.contains("probe: updating"), "{log}");

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(message.contains("the updater did not run"), "{message}");
    assert!(
        message.contains("could not remove its unit file"),
        "{message}"
    );
    assert!(!message.contains("not started again"), "{message}");
}

/// The same with a unit that cannot be removed when asked again either:
/// the put-back's removal of it, under its lock, fails too. The service
/// stays installed and stopped, and the error and the audit row say it was
/// not started again and how to start it, never that it was not stopped.
/// Not seen running, it leaves the sandbox not whole: recorded failed, and
/// the next update is refused until its services are put back as a whole.
#[test]
fn a_step_six_stop_that_strands_a_service_for_good_says_it_was_not_started_again() {
    use crate::model::sandbox::SandboxState;
    use crate::service::ServiceManager;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    let first = installed_before[0].clone();
    *fake.strand.borrow_mut() = Some(first.as_str().to_owned());
    let rows_before = runtime_update_rows(&lab);
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("could not remove its unit file"), "{said}");
    assert!(!said.contains("were not stopped"), "{said}");
    assert!(!said.contains("running again"), "{said}");
    assert!(said.contains("not started again"), "{said}");
    assert!(
        said.contains(&format!("`enclos sandbox start {}`", lab.name)),
        "{said}"
    );

    // What the person is told matches what is there: installed, stopped.
    assert!(
        lab.engine
            .installed_labels(&lab.name)
            .unwrap()
            .contains(&first)
    );
    assert!(fake.stopped_by_hand(&first).unwrap());
    let SandboxState::Failed { reason } = lab.engine.record(&lab.name).unwrap().state else {
        panic!("not recorded failed");
    };
    assert!(
        reason.contains(&format!(
            "left {first} as it is (its unit could not be removed first: "
        )),
        "{reason}"
    );
    assert!(
        said.contains(&format!(
            "run `enclos sandbox start {}` to put its services back as a whole",
            lab.name
        )),
        "{said}"
    );

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(
        message.contains(&format!(
            "; {first} was not started again: its unit could not be removed first ("
        )),
        "{message}"
    );

    // The next update is refused before anything is stopped.
    fake.stopped.borrow_mut().clear();
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err()
        .to_string();
    assert!(err.contains("is recorded failed"), "{err}");
    assert!(fake.stopped.borrow().is_empty(), "{:?}", fake.stopped);
}

/// A stranded service whose state the manager cannot give: whether it runs
/// is not guessed. Nothing is started, and the error and the audit row say
/// the services were left as they were.
#[test]
fn a_step_six_stop_that_strands_a_service_the_manager_cannot_describe_starts_nothing() {
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    let first = installed_before[0].clone();
    *fake.strand.borrow_mut() = Some(first.as_str().to_owned());
    *fake.strand_once.borrow_mut() = true;
    *fake.refuse_status.borrow_mut() = true;
    let starts_before = entries_of(&lab, "sandbox start");
    let rows_before = runtime_update_rows(&lab);
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("could not remove its unit file"), "{said}");
    assert!(said.contains("launchctl did not answer"), "{said}");
    assert!(said.contains("left as they were"), "{said}");
    assert!(!said.contains("were not stopped"), "{said}");
    assert!(!said.contains("running again"), "{said}");
    assert!(!said.contains("not started again"), "{said}");
    assert_eq!(entries_of(&lab, "sandbox start"), starts_before);
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        installed_before
    );
    assert!(fake.unloaded.borrow().contains(&first));

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(
        message.contains("its services were left as they were"),
        "{message}"
    );
}

/// The proxy was stopped by
/// hand before the update began, and step 6 is refused by a damaged audit
/// log before it stops anything. The proxy is not step 6's: nothing is
/// started, the gateway is not removed and installed again, and the proxy
/// stays as the person left it.
#[test]
fn a_step_six_refused_before_any_stop_does_not_count_a_service_stopped_by_hand() {
    use crate::service::ServiceManager;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    let proxy = lab.engine.label(&lab.name, Unit::Proxy).unwrap();
    fake.unloaded.borrow_mut().push(proxy.clone());
    assert!(fake.stopped_by_hand(&proxy).unwrap());
    let units_before = fake.started.borrow().clone();
    let path = lab.engine.layout.audit_log();
    let text = std::fs::read_to_string(&path).unwrap();
    let damaged = text.replacen("\"init\"", "\"edited\"", 1);
    assert_ne!(damaged, text);
    std::fs::write(&path, &damaged).unwrap();

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("is damaged"), "{said}");
    assert!(
        said.contains("The update stopped none of its services."),
        "{said}"
    );
    assert!(!said.contains("running again"), "{said}");
    assert!(!said.contains("not started again"), "{said}");
    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(*fake.started.borrow(), units_before);
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        installed_before
    );
    assert!(fake.stopped_by_hand(&proxy).unwrap(), "left as it was");
}

/// The same with a service the manager was already stopping before the
/// update began, as one `systemctl --user stop` left `deactivating`: step 6
/// asked no stop of it, so it is not step 6's. Nothing is started again,
/// and the error says the update stopped none of the services.
#[test]
fn a_step_six_refused_before_any_stop_does_not_count_a_service_being_stopped() {
    use crate::service::fake::FakeServices;
    use crate::service::{RunState, ServiceManager};
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    let first = installed_before[0].clone();
    fake.stopping.borrow_mut().push(first.clone());
    assert_eq!(fake.run_state(&first).unwrap(), RunState::Stopping);
    let units_before = fake.started.borrow().clone();
    let path = lab.engine.layout.audit_log();
    let text = std::fs::read_to_string(&path).unwrap();
    let damaged = text.replacen("\"init\"", "\"edited\"", 1);
    assert_ne!(damaged, text);
    std::fs::write(&path, &damaged).unwrap();

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("is damaged"), "{said}");
    assert!(
        said.contains("The update stopped none of its services."),
        "{said}"
    );
    assert!(!said.contains("may still be ending"), "{said}");
    assert!(!said.contains("running again"), "{said}");
    assert!(!said.contains("not started again"), "{said}");
    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(*fake.started.borrow(), units_before);
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        installed_before
    );
    assert_eq!(fake.run_state(&first).unwrap(), RunState::Stopping);
}

/// Step 6 fails when the service manager does not answer the listing its
/// removal begins with, after the update read what each service was doing:
/// the manager's own error, as a refused stop is, but no stop was asked. So
/// nothing is hedged as "may still be stopping", nothing is started again,
/// and the error and the audit row say the update stopped none of the
/// services. With `first_stopping`, the manager was already stopping the
/// first service before the update began, and it goes on doing so.
fn a_step_six_listing_refused_before_any_stop(first_stopping: bool) {
    use crate::service::fake::FakeServices;
    use crate::service::{RunState, ServiceManager};
    use std::cell::Cell;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    let first = installed_before[0].clone();
    if first_stopping {
        fake.stopping.borrow_mut().push(first.clone());
        assert_eq!(fake.run_state(&first).unwrap(), RunState::Stopping);
    }
    let units_before = fake.started.borrow().clone();
    // The next listing after the update reads what a service is doing (just
    // before step 6) fails, once: the one `remove_services` begins with.
    let (fake_again, armed) = (Rc::clone(&fake), Cell::new(true));
    *fake.on_run_state.borrow_mut() = Some(Box::new(move |_| {
        if armed.replace(false) {
            *fake_again.refuse_installed.borrow_mut() = true;
            *fake_again.refuse_installed_once.borrow_mut() = true;
        }
    }));
    let starts_before = entries_of(&lab, "sandbox start");
    let removes_before = entries_of(&lab, "services remove");
    let rows_before = runtime_update_rows(&lab);

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    *fake.on_run_state.borrow_mut() = None;
    let said = err.to_string();
    assert!(
        said.contains("the service manager did not answer"),
        "{said}"
    );
    assert!(said.contains("did not run"), "{said}");
    assert!(
        said.contains("The update stopped none of its services."),
        "{said}"
    );
    assert!(
        !said.contains("as far as the service manager reports"),
        "{said}"
    );
    assert!(!said.contains("may still be ending"), "{said}");
    assert!(!said.contains("running again"), "{said}");
    assert!(!said.contains("not started again"), "{said}");
    assert!(!said.contains("could not be told"), "{said}");

    // No stop was asked, and nothing was removed or started.
    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(entries_of(&lab, "services remove"), removes_before);
    assert_eq!(entries_of(&lab, "sandbox start"), starts_before);
    assert_eq!(*fake.started.borrow(), units_before);
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        installed_before
    );
    let expected = match first_stopping {
        true => RunState::Stopping,
        false => RunState::Runs,
    };
    assert_eq!(fake.run_state(&first).unwrap(), expected);
    let log = std::fs::read_to_string(lab.engine.update_log(&lab.name)).unwrap_or_default();
    assert!(!log.contains("probe: updating"), "{log}");

    // One failed row for the run, with the manager's error and no hedge.
    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows
        .last()
        .unwrap()
        .as_ref()
        .unwrap_or_else(|| panic!("expected finished audit row: {rows:?}"));
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert_eq!(
        message,
        "the updater did not run: the service manager did not answer"
    );
}

#[test]
fn a_step_six_listing_refused_before_any_stop_hedges_nothing() {
    a_step_six_listing_refused_before_any_stop(false);
}

#[test]
fn a_step_six_listing_refused_before_any_stop_leaves_a_service_being_stopped_alone() {
    a_step_six_listing_refused_before_any_stop(true);
}

/// Runs step 6's stop on a running sandbox with services, after `arrange`,
/// and gives how it failed, with the lab and the manager to look at.
fn step_six_failure(
    arrange: impl FnOnce(&Lab, &std::rc::Rc<crate::service::fake::FakeServices>),
) -> (
    crate::engine::sandbox::StopFailure,
    Lab,
    std::rc::Rc<crate::service::fake::FakeServices>,
) {
    let fake = std::rc::Rc::new(crate::service::fake::FakeServices::default());
    let (lab, _rt) = running_lab_with_services_and_updater(&fake);
    arrange(&lab, &fake);
    let failure = lab
        .engine
        .stop_services_and_sessions(&alice(), &lab.name)
        .unwrap_err();
    fake.on_stop.borrow_mut().take();
    fake.on_installed.borrow_mut().take();
    (failure, lab, fake)
}

/// Puts a folder where the audit log was: every read and write of it fails.
fn audit_log_to_folder(path: &Path) {
    std::fs::remove_file(path).unwrap();
    std::fs::create_dir(path).unwrap();
}

/// How far a failed step 6 got comes from its own call path, whatever the
/// error is: a refused listing and a refused stop are both the manager's
/// error, an unrecorded result comes before or after the failed stop, and
/// the manager's error under the lock comes after every stop was done.
#[test]
fn a_failed_step_six_says_from_its_call_path_whether_a_stop_it_asked_failed() {
    use crate::engine::sandbox::StopPhase;
    use crate::runtime::ServiceName;
    use crate::service::ServiceLabel;
    use std::cell::Cell;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let gateway_of = |lab: &Lab| {
        lab.engine
            .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
            .unwrap()
    };
    let proxy_of = |lab: &Lab| lab.engine.label(&lab.name, Unit::Proxy).unwrap();
    let stopped = |fake: &Rc<crate::service::fake::FakeServices>| fake.stopped.borrow().clone();

    // Before any stop: the listing the removal begins with is refused.
    let (f, _lab, fake) = step_six_failure(|_, fake| *fake.refuse_installed.borrow_mut() = true);
    assert_eq!(f.phase, StopPhase::BeforeStops, "{:?}", f.error);
    assert!(matches!(f.error.root(), Error::Service(_)), "{:?}", f.error);
    assert!(stopped(&fake).is_empty());

    // Before any stop: the audit log is damaged.
    let (f, _lab, fake) = step_six_failure(|lab, _| {
        let path = lab.engine.layout.audit_log();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replacen("\"init\"", "\"edited\"", 1)).unwrap();
    });
    assert_eq!(f.phase, StopPhase::BeforeStops, "{:?}", f.error);
    assert!(f.error.to_string().contains("is damaged"), "{}", f.error);
    assert!(stopped(&fake).is_empty());

    // Before any stop: the log passed its check, then the entry that opens
    // the removal cannot be written.
    let (f, _lab, fake) = step_six_failure(|lab, fake| {
        let (path, once) = (lab.engine.layout.audit_log(), Cell::new(true));
        *fake.on_installed.borrow_mut() = Some(Box::new(move || {
            if once.replace(false) {
                audit_log_to_folder(&path);
            }
        }));
    });
    assert_eq!(f.phase, StopPhase::BeforeStops, "{:?}", f.error);
    assert!(
        !matches!(f.error.root(), Error::Service(_) | Error::Unrecorded { .. }),
        "{:?}",
        f.error
    );
    assert!(stopped(&fake).is_empty());

    // At a stop: the first service refuses it.
    let (f, lab, fake) = step_six_failure(|lab, fake| {
        *fake.refuse_stop.borrow_mut() = Some(gateway_of(lab).as_str().to_owned());
    });
    assert_eq!(f.phase, StopPhase::AtStop, "{:?}", f.error);
    assert!(matches!(f.error.root(), Error::Service(_)), "{:?}", f.error);
    assert!(stopped(&fake).is_empty());
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        [gateway_of(&lab), proxy_of(&lab)]
    );

    // At a stop, with the removal's result not recorded either: the gateway
    // is removed, the log becomes unwritable, the proxy refuses.
    let (f, lab, fake) = step_six_failure(|lab, fake| {
        let (path, gateway) = (lab.engine.layout.audit_log(), gateway_of(lab));
        *fake.refuse_stop.borrow_mut() = Some(proxy_of(lab).as_str().to_owned());
        *fake.on_stop.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
            if *l == gateway {
                audit_log_to_folder(&path);
            }
        }));
    });
    assert_eq!(f.phase, StopPhase::AtStop, "{:?}", f.error);
    assert!(
        matches!(f.error.root(), Error::Unrecorded { .. }),
        "{:?}",
        f.error
    );
    assert_eq!(stopped(&fake), [gateway_of(&lab)]);

    // After every stop: the removal's result is not recorded.
    let (f, lab, fake) = step_six_failure(|lab, fake| {
        let (path, proxy) = (lab.engine.layout.audit_log(), proxy_of(lab));
        *fake.on_stop.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
            if *l == proxy {
                audit_log_to_folder(&path);
            }
        }));
    });
    assert_eq!(f.phase, StopPhase::AfterStops, "{:?}", f.error);
    assert!(
        matches!(f.error.root(), Error::Unrecorded { .. }),
        "{:?}",
        f.error
    );
    assert_eq!(stopped(&fake), [gateway_of(&lab), proxy_of(&lab)]);

    // After every stop: the manager's own error, from the listing under the
    // lock that checks no start installed the services again meanwhile.
    let (f, lab, fake) = step_six_failure(|lab, fake| {
        super::sandbox::put(
            &lab.engine,
            &super::sandbox::session_of(&lab.engine, &lab.name, super::sandbox::gone_process()),
        );
        let (manager, proxy) = (Rc::clone(fake), proxy_of(lab));
        *fake.on_stop.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
            if *l == proxy {
                *manager.refuse_installed.borrow_mut() = true;
            }
        }));
    });
    assert_eq!(f.phase, StopPhase::AfterStops, "{:?}", f.error);
    assert!(matches!(f.error.root(), Error::Service(_)), "{:?}", f.error);
    assert_eq!(stopped(&fake), [gateway_of(&lab), proxy_of(&lab)]);
}

/// Makes the listing step 6's removal begins with fail once, as
/// [`a_step_six_listing_refused_before_any_stop`] does, and runs
/// `meanwhile` just before it: the first listing after the update reads
/// what a service is doing.
fn refuse_step_six_listing(
    fake: &std::rc::Rc<crate::service::fake::FakeServices>,
    meanwhile: impl Fn() + 'static,
) {
    use std::cell::Cell;
    use std::rc::Rc;
    // 0: before step 6 read what a service is doing; 1: armed; 2: done.
    let stage = Rc::new(Cell::new(0u8));
    let read = Rc::clone(&stage);
    *fake.on_run_state.borrow_mut() = Some(Box::new(move |_| {
        if read.get() == 0 {
            read.set(1);
        }
    }));
    let fake_again = Rc::clone(fake);
    *fake.on_installed.borrow_mut() = Some(Box::new(move || {
        if stage.get() == 1 {
            stage.set(2);
            meanwhile();
            *fake_again.refuse_installed.borrow_mut() = true;
            *fake_again.refuse_installed_once.borrow_mut() = true;
        }
    }));
}

/// Another `runtime update` of the same sandbox opens its own removal "for
/// runtime update" in the audit log while this one's step 6 fails at the
/// listing, before any stop of its own. Whether this step 6 asked a stop
/// comes from its own call path, not from what the log holds: it hedges
/// nothing, starts nothing again and says it stopped none of the services.
#[test]
fn a_step_six_listing_refused_beside_a_concurrent_removal_entry_hedges_nothing() {
    use crate::service::fake::FakeServices;
    use crate::service::{RunState, ServiceManager};
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    let first = installed_before[0].clone();
    let layout = lab.engine.layout.clone();
    let target = lab.name.to_string();
    let message = format!(
        "removing {} for runtime update",
        installed_before
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    );
    // What a concurrent update's `remove_services` writes just before its
    // first stop, from another engine on the same home.
    refuse_step_six_listing(&fake, move || {
        let other = Engine::open(layout.clone(), crate::state::Wait::Command);
        other
            .note(
                &alice(),
                "services remove",
                Some(target.clone()),
                Outcome::ok(message.clone()),
            )
            .unwrap();
    });
    let units_before = fake.started.borrow().clone();
    let starts_before = entries_of(&lab, "sandbox start");
    let removes_before = entries_of(&lab, "services remove");
    let rows_before = runtime_update_rows(&lab);

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_run_state.borrow_mut().take();
    fake.on_installed.borrow_mut().take();
    let said = err.to_string();
    assert!(
        said.contains("the service manager did not answer"),
        "{said}"
    );
    assert!(
        said.contains("The update stopped none of its services."),
        "{said}"
    );
    assert!(
        !said.contains("as far as the service manager reports"),
        "{said}"
    );
    assert!(!said.contains("may still be ending"), "{said}");
    assert!(!said.contains("running again"), "{said}");
    assert!(!said.contains("could not be told"), "{said}");

    // The other update's entry is there, within this step 6; this one
    // asked no stop and removed or started nothing.
    assert_eq!(entries_of(&lab, "services remove"), removes_before + 1);
    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(entries_of(&lab, "sandbox start"), starts_before);
    assert_eq!(*fake.started.borrow(), units_before);
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        installed_before
    );
    assert_eq!(fake.run_state(&first).unwrap(), RunState::Runs);

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert_eq!(
        message,
        "the updater did not run: the service manager did not answer"
    );
}

/// The audit log becomes unreadable (here a folder stands where the file
/// was) as step 6 fails at that listing, before any stop. Whether step 6
/// asked a stop is not read back from the log, so the failure is still told
/// as one that stopped nothing, never as one that "could not be told", and
/// nothing is started or removed.
#[test]
fn a_step_six_listing_refused_with_the_audit_log_unreadable_says_nothing_was_stopped() {
    use crate::service::fake::FakeServices;
    use crate::service::{RunState, ServiceManager};
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    let first = installed_before[0].clone();
    let path = lab.engine.layout.audit_log();
    refuse_step_six_listing(&fake, move || {
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
    });
    let units_before = fake.started.borrow().clone();

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_run_state.borrow_mut().take();
    fake.on_installed.borrow_mut().take();
    assert!(lab.engine.audit(None).is_err(), "the log stays unreadable");
    let said = err.to_string();
    assert!(
        said.contains("the service manager did not answer"),
        "{said}"
    );
    assert!(
        said.contains("The update stopped none of its services."),
        "{said}"
    );
    assert!(!said.contains("could not be told"), "{said}");
    assert!(!said.contains("left as they were"), "{said}");
    assert!(!said.contains("may still be ending"), "{said}");
    assert!(!said.contains("running again"), "{said}");

    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(*fake.started.borrow(), units_before);
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        installed_before
    );
    assert_eq!(fake.run_state(&first).unwrap(), RunState::Runs);
}

/// The listing that snapshots what step 6 is about to remove fails, after
/// the earlier listing that found the services answered. Nothing was
/// stopped and the updater did not run: the person is told so, with the
/// manager's error, and the run is in the audit log as failed, as any other
/// failure before the updater is.
#[test]
fn a_refused_listing_before_step_six_says_the_updater_did_not_run_and_audits_it() {
    use crate::model::sandbox::SandboxState;
    use crate::service::fake::FakeServices;
    use crate::service::{RunState, ServiceManager};
    use std::cell::Cell;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    let first = installed_before[0].clone();
    // The update log is created just before the snapshot, after
    // `has_services` and every other listing of the update: the first
    // listing that finds it is the snapshot's, and only it is refused.
    let log = lab.engine.update_log(&lab.name);
    assert!(!log.exists(), "{}", log.display());
    let refused = Rc::new(Cell::new(0u8));
    let (count, manager, seen) = (Rc::clone(&refused), Rc::clone(&fake), log.clone());
    *fake.on_installed.borrow_mut() = Some(Box::new(move || {
        if count.get() == 0 && seen.exists() {
            count.set(1);
            *manager.refuse_installed.borrow_mut() = true;
            *manager.refuse_installed_once.borrow_mut() = true;
        }
    }));
    let units_before = fake.started.borrow().clone();
    let starts_before = entries_of(&lab, "sandbox start");
    let removes_before = entries_of(&lab, "services remove");
    let rows_before = runtime_update_rows(&lab);

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_installed.borrow_mut().take();
    assert_eq!(refused.get(), 1, "the snapshot's listing was refused");
    assert!(matches!(err.root(), Error::Service(_)), "{err:?}");
    let said = err.to_string();
    assert!(
        said.contains(&format!(
            "the Hermes updater did not run in sandbox {}",
            lab.name
        )),
        "{said}"
    );
    assert!(
        said.contains("the service manager did not answer"),
        "{said}"
    );
    assert!(said.contains("none was stopped"), "{said}");
    assert!(
        said.contains(&format!("run `enclos runtime update {}` again", lab.name)),
        "{said}"
    );
    assert!(!said.contains("running again"), "{said}");
    assert!(!said.contains("could not be told"), "{said}");

    // The updater never ran, nothing was stopped, removed or started.
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(!text.contains("probe: updating"), "{text}");
    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(entries_of(&lab, "services remove"), removes_before);
    assert_eq!(entries_of(&lab, "sandbox start"), starts_before);
    assert_eq!(*fake.started.borrow(), units_before);
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        installed_before
    );
    assert_eq!(fake.run_state(&first).unwrap(), RunState::Runs);
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );

    // With the audit log writable, the run is there as failed, once.
    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert_eq!(
        message,
        "the updater did not run: the service manager did not answer"
    );
}

/// The same with the first service refusing its stop: the proxy, stopped
/// by hand before, does not make the failed stop read as one that stopped
/// something, so nothing is removed and installed again. The first, which
/// the manager was asked to stop, is said to run as it reports, with how
/// to start it should that stop yet finish.
#[test]
fn a_step_six_stop_refused_beside_a_service_stopped_by_hand_starts_nothing_again() {
    use crate::service::ServiceManager;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    let first = installed_before[0].clone();
    let proxy = lab.engine.label(&lab.name, Unit::Proxy).unwrap();
    assert_ne!(first, proxy);
    fake.unloaded.borrow_mut().push(proxy.clone());
    *fake.refuse_stop.borrow_mut() = Some(first.as_str().to_owned());
    let units_before = fake.started.borrow().clone();
    let starts_before = entries_of(&lab, "sandbox start");
    let rows_before = runtime_update_rows(&lab);
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("would not stop"), "{said}");
    assert!(
        said.contains("stopped none of its services as far as the service manager reports"),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "reports {first} running, but may still be ending it"
        )),
        "{said}"
    );
    assert!(!said.contains(&format!("{proxy} running")), "{said}");
    assert!(!said.contains("running again"), "{said}");
    assert!(!said.contains("not started again"), "{said}");

    assert_eq!(entries_of(&lab, "sandbox start"), starts_before);
    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(*fake.started.borrow(), units_before);
    assert!(fake.stopped_by_hand(&proxy).unwrap(), "left as it was");
    assert!(!fake.stopped_by_hand(&first).unwrap());

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(
        message.contains(&format!("; {first} may still be stopping")),
        "{message}"
    );
    assert!(!message.contains("not started again"), "{message}");
}

/// Step 6 removes a service stopped by hand before the update, then the
/// proxy refuses its stop. No service that ran was stopped, so the running
/// proxy is not removed and installed again; the error says the stopped one
/// was removed and how to install it again.
#[test]
fn a_step_six_stop_that_removed_only_a_service_stopped_by_hand_says_so() {
    use crate::model::sandbox::SandboxState;
    use crate::runtime::ServiceName;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    let proxy = lab.engine.label(&lab.name, Unit::Proxy).unwrap();
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        [gateway.clone(), proxy.clone()]
    );
    fake.unloaded.borrow_mut().push(gateway.clone());
    *fake.refuse_stop.borrow_mut() = Some(proxy.as_str().to_owned());
    let starts_before = entries_of(&lab, "sandbox start");
    let rows_before = runtime_update_rows(&lab);
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("would not stop"), "{said}");
    assert!(
        said.contains(&format!(
            "stopped none of its running services as far as the service manager reports, and removed {gateway}, stopped before it began: `enclos sandbox start {}` installs it again",
            lab.name
        )),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "reports {proxy} running, but may still be ending it"
        )),
        "{said}"
    );
    assert!(!said.contains("running again"), "{said}");
    assert!(!said.contains("not started again"), "{said}");

    assert_eq!(entries_of(&lab, "sandbox start"), starts_before);
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        std::slice::from_ref(&proxy)
    );
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(
        message.contains(&format!("; removed {gateway}, stopped before the update")),
        "{message}"
    );
    assert!(
        message.contains(&format!("; {proxy} may still be stopping")),
        "{message}"
    );
}

/// Step 6 fails at the listing its removal begins with, before any stop,
/// and meanwhile a service that ran when the update read it stops on its
/// own (`gone` false: it stays installed, stopped) or is removed by hand
/// (`gone` true). This update stopped nothing, so it starts nothing: the
/// service stays as it went, no `sandbox start` runs, nothing else is
/// removed or installed again, and the error says the update stopped none
/// of the services.
fn a_step_six_listing_refused_as_a_service_stops_on_its_own(gone: bool) {
    use crate::runtime::ServiceName;
    use crate::service::ServiceManager;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    assert!(installed_before.contains(&gateway), "{installed_before:?}");
    let (manager, stops) = (Rc::clone(&fake), gateway.clone());
    refuse_step_six_listing(&fake, move || match gone {
        true => manager.started.borrow_mut().retain(|u| u.label != stops),
        false => manager.unloaded.borrow_mut().push(stops.clone()),
    });
    let units_left = |fake: &FakeServices| {
        let mut units = fake.started.borrow().clone();
        units.retain(|u| u.label != gateway);
        units
    };
    let others_before = units_left(&fake);
    let starts_before = entries_of(&lab, "sandbox start");
    let removes_before = entries_of(&lab, "services remove");
    let rows_before = runtime_update_rows(&lab);

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_run_state.borrow_mut().take();
    fake.on_installed.borrow_mut().take();
    let said = err.to_string();
    assert!(
        said.contains("the service manager did not answer"),
        "{said}"
    );
    assert!(
        said.contains("The update stopped none of its services."),
        "{said}"
    );
    assert!(!said.contains("installed again"), "{said}");
    assert!(!said.contains("running again"), "{said}");
    assert!(!said.contains("not started again"), "{said}");

    // Nothing was stopped, removed, started or installed by the update.
    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(entries_of(&lab, "services remove"), removes_before);
    assert_eq!(entries_of(&lab, "sandbox start"), starts_before);
    assert_eq!(units_left(&fake), others_before);
    let installed = lab.engine.installed_labels(&lab.name).unwrap();
    match gone {
        true => assert!(!installed.contains(&gateway), "{installed:?}"),
        false => {
            assert_eq!(installed, installed_before);
            assert!(fake.stopped_by_hand(&gateway).unwrap(), "left as it went");
        }
    }

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert_eq!(
        message,
        "the updater did not run: the service manager did not answer"
    );
}

#[test]
fn a_step_six_listing_refused_as_a_service_stops_on_its_own_starts_nothing() {
    a_step_six_listing_refused_as_a_service_stops_on_its_own(false);
}

#[test]
fn a_step_six_listing_refused_as_a_service_is_removed_by_hand_starts_nothing() {
    a_step_six_listing_refused_as_a_service_stops_on_its_own(true);
}

/// Step 6 fails at its first stop, the gateway's, and meanwhile the proxy
/// after it, which ran when the update read it, stops on its own. Step 6
/// asked no stop of the proxy, so its stop is not the update's: nothing is
/// started, the proxy stays stopped, and the gateway, which the manager
/// reports running, is said to be perhaps still stopping.
#[test]
fn a_step_six_stop_refused_as_a_later_service_stops_on_its_own_starts_nothing() {
    use crate::runtime::ServiceName;
    use crate::service::ServiceManager;
    use crate::service::fake::FakeServices;
    use std::cell::Cell;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    let proxy = lab.engine.label(&lab.name, Unit::Proxy).unwrap();
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        [gateway.clone(), proxy.clone()]
    );
    *fake.refuse_stop.borrow_mut() = Some(gateway.as_str().to_owned());
    // The proxy stops at the listing step 6's removal begins with, after
    // the update read what each service was doing.
    let read = Rc::new(Cell::new(false));
    let seen = Rc::clone(&read);
    *fake.on_run_state.borrow_mut() = Some(Box::new(move |_| seen.set(true)));
    let (manager, stops, once) = (Rc::clone(&fake), proxy.clone(), Cell::new(true));
    *fake.on_installed.borrow_mut() = Some(Box::new(move || {
        if read.get() && once.replace(false) {
            manager.unloaded.borrow_mut().push(stops.clone());
        }
    }));
    let units_before = fake.started.borrow().clone();
    let starts_before = entries_of(&lab, "sandbox start");

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_run_state.borrow_mut().take();
    fake.on_installed.borrow_mut().take();
    let said = err.to_string();
    assert!(said.contains("would not stop"), "{said}");
    assert!(
        said.contains("stopped none of its services as far as the service manager reports"),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "reports {gateway} running, but may still be ending it"
        )),
        "{said}"
    );
    assert!(!said.contains("installed again"), "{said}");
    assert!(!said.contains("not started again"), "{said}");

    assert_eq!(entries_of(&lab, "sandbox start"), starts_before);
    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(*fake.started.borrow(), units_before);
    assert!(fake.stopped_by_hand(&proxy).unwrap(), "left as it went");
}

/// Step 6 removes the running gateway, then the proxy, stopped by hand
/// before the update, refuses its stop once. Only the gateway, which ran
/// and which step 6 removed, is put back: the proxy is not removed and
/// installed again, so it stays stopped as the person left it. The error
/// names what was installed again and says the manager was asked to start
/// it, never that it runs.
#[test]
fn a_step_six_stop_puts_back_only_the_running_services_it_removed() {
    use crate::model::sandbox::SandboxState;
    use crate::runtime::ServiceName;
    use crate::service::ServiceManager;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    let proxy = lab.engine.label(&lab.name, Unit::Proxy).unwrap();
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    assert_eq!(installed_before, [gateway.clone(), proxy.clone()]);
    fake.unloaded.borrow_mut().push(proxy.clone());
    // Once: a start that removed the proxy, as `sandbox start` does, would
    // then install it and start it again.
    *fake.refuse_stop.borrow_mut() = Some(proxy.as_str().to_owned());
    *fake.refuse_stop_once.borrow_mut() = true;
    let unit_of = |fake: &FakeServices, label: &crate::service::ServiceLabel| {
        fake.started
            .borrow()
            .iter()
            .find(|u| u.label == *label)
            .cloned()
    };
    let gateway_before = unit_of(&fake, &gateway).unwrap();
    let proxy_before = unit_of(&fake, &proxy).unwrap();
    let starts_before = entries_of(&lab, "sandbox start");
    let rows_before = runtime_update_rows(&lab);

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("would not stop"), "{said}");
    assert!(said.contains("did not run"), "{said}");
    assert!(
        said.contains(&format!(
            "The services it was stopping were installed again ({gateway}) and the service manager was asked to start them: `enclos logs {}` shows how they start.",
            lab.name
        )),
        "{said}"
    );
    assert!(!said.contains("running again"), "{said}");
    assert!(!said.contains("not started again"), "{said}");

    // One start, of the gateway alone; the proxy was asked one stop, step
    // 6's, and is as the person left it.
    assert_eq!(entries_of(&lab, "sandbox start"), starts_before + 1);
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        installed_before
    );
    assert_eq!(unit_of(&fake, &gateway).unwrap(), gateway_before);
    assert_eq!(unit_of(&fake, &proxy).unwrap(), proxy_before);
    assert!(fake.stopped_by_hand(&proxy).unwrap(), "left as it was");
    assert!(!fake.stopped_by_hand(&gateway).unwrap());
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
    let log = std::fs::read_to_string(lab.engine.update_log(&lab.name)).unwrap_or_default();
    assert!(!log.contains("probe: updating"), "{log}");

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(
        message.ends_with(&format!("; installed {gateway} again")),
        "{message}"
    );
}

/// systemd's `stop` deletes the gateway's unit file, then fails at
/// `daemon-reload`, so step 6 asks no stop of the proxy, which runs. The
/// gateway, whose stop step 6 asked, is put back; the proxy, gone from
/// nothing and asked nothing, is not removed and installed again.
#[test]
fn a_step_six_stop_that_removed_a_unit_then_failed_puts_back_that_one_alone() {
    use crate::model::sandbox::SandboxState;
    use crate::runtime::ServiceName;
    use crate::service::ServiceManager;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    let proxy = lab.engine.label(&lab.name, Unit::Proxy).unwrap();
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    assert_eq!(installed_before, [gateway.clone(), proxy.clone()]);
    *fake.remove_then_fail.borrow_mut() = Some(gateway.as_str().to_owned());
    let unit_of = |label: &crate::service::ServiceLabel| {
        fake.started
            .borrow()
            .iter()
            .find(|u| u.label == *label)
            .cloned()
    };
    let gateway_before = unit_of(&gateway).unwrap();
    let proxy_before = unit_of(&proxy).unwrap();
    let starts_before = entries_of(&lab, "sandbox start");
    let rows_before = runtime_update_rows(&lab);

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.remove_then_fail.borrow_mut().take();
    let said = err.to_string();
    assert!(said.contains("could not reload"), "{said}");
    assert!(said.contains("did not run"), "{said}");
    assert!(
        said.contains(&format!("were installed again ({gateway})")),
        "{said}"
    );

    // The proxy was asked no stop, by step 6 or by the start that put the
    // gateway back, and runs as it was.
    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(unit_of(&proxy).unwrap(), proxy_before);
    assert!(!fake.stopped_by_hand(&proxy).unwrap(), "runs as it was");
    assert_eq!(unit_of(&gateway).unwrap(), gateway_before);
    assert_eq!(entries_of(&lab, "sandbox start"), starts_before + 1);
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        installed_before
    );
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
    let log = std::fs::read_to_string(lab.engine.update_log(&lab.name)).unwrap_or_default();
    assert!(!log.contains("probe: updating"), "{log}");

    // Step 6's removal is recorded as it was: the gateway's stop failed
    // after it removed the unit, so whether the gateway is still installed
    // is not said to be known, and of the proxy, asked nothing, only that:
    // never that it is still installed. The put-back removed nothing, so
    // that is the last removal recorded.
    let removed: Vec<(AuditResult, String)> = lab
        .engine
        .audit(None)
        .unwrap()
        .into_iter()
        .filter(|e| e.intent.command == "services removed")
        .filter_map(|e| e.finished.map(|f| (f.outcome.result, f.outcome.message)))
        .collect();
    assert_eq!(
        removed.last().unwrap(),
        &(
            AuditResult::Failed,
            format!(
                "removed none; could not remove {gateway}: removed {gateway}, then the manager could not reload; whether {gateway} is still installed is not known; not asked to stop: {proxy}"
            )
        ),
        "{removed:?}"
    );
    assert!(
        !removed.last().unwrap().1.contains("still installed:"),
        "{removed:?}"
    );

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(
        message.ends_with(&format!("; installed {gateway} again")),
        "{message}"
    );
}

/// The gateway and proxy labels of a lab, and the unit installed now for
/// `label`, if any.
fn gateway_and_proxy(lab: &Lab) -> (crate::service::ServiceLabel, crate::service::ServiceLabel) {
    use crate::runtime::ServiceName;
    (
        lab.engine
            .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
            .unwrap(),
        lab.engine.label(&lab.name, Unit::Proxy).unwrap(),
    )
}

fn unit_now(
    fake: &crate::service::fake::FakeServices,
    label: &crate::service::ServiceLabel,
) -> Option<crate::service::ServiceUnit> {
    fake.started
        .borrow()
        .iter()
        .find(|u| u.label == *label)
        .cloned()
}

/// A failed step 6 removed the gateway, and the proxy refused its stop.
/// After the put-back read the record (running) and before it installs
/// anything, a `sandbox stop` runs to its end: it removes what is installed
/// and records the sandbox stopped. That decision stands: under its lock
/// the put-back finds the record changed, installs nothing, records
/// nothing, and says why.
#[test]
fn a_stop_that_ends_after_the_put_back_read_the_record_stays_done() {
    use crate::model::sandbox::SandboxState;
    use crate::service::fake::FakeServices;
    use std::cell::Cell;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let (gateway, proxy) = gateway_and_proxy(&lab);
    *fake.refuse_stop.borrow_mut() = Some(proxy.as_str().to_owned());
    // Armed by step 6's removal of the gateway; fired by the listing the
    // put-back reads once it has read the record.
    let armed = Rc::new(Cell::new(false));
    let arm = (Rc::clone(&armed), gateway.clone());
    *fake.on_stop.borrow_mut() = Some(Box::new(move |l| {
        if *l == arm.1 {
            arm.0.set(true);
        }
    }));
    let (manager, db, sandbox) = (
        Rc::clone(&fake),
        lab.engine.layout.state_db(),
        lab.name.to_string(),
    );
    *fake.on_installed.borrow_mut() = Some(Box::new(move || {
        if armed.replace(false) {
            manager.started.borrow_mut().clear();
            rusqlite::Connection::open(&db)
                .unwrap()
                .execute(
                    "UPDATE sandboxes SET state = 'stopped' WHERE name = ?1",
                    [&sandbox],
                )
                .unwrap();
        }
    }));
    let starts_before = entries_of(&lab, "sandbox start");
    let rows_before = runtime_update_rows(&lab);

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_installed.borrow_mut().take();
    fake.on_stop.borrow_mut().take();
    fake.refuse_stop.borrow_mut().take();
    let said = err.to_string();
    assert!(said.contains("would not stop"), "{said}");
    assert!(
        said.contains(
            "A command that ran meanwhile changed the sandbox (a `sandbox stop`), so none of the services it was stopping was installed again"
        ),
        "{said}"
    );
    assert!(!said.contains("were installed again ("), "{said}");

    // Stopped, with nothing installed, as the stop left it.
    assert!(
        fake.started.borrow().is_empty(),
        "{:?}",
        fake.started.borrow()
    );
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Stopped
    );
    assert_eq!(entries_of(&lab, "sandbox start"), starts_before);
    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(
        message.ends_with(
            "; a command that ran meanwhile changed the sandbox, so none of its services was installed again"
        ),
        "{message}"
    );
}

/// A failed step 6 removed the gateway, and the proxy refused its stop and
/// runs. After the put-back read what is installed, another `sandbox start`
/// installs the gateway itself. The put-back finds it there under its lock
/// and leaves it as that start left it: it is not removed, not replaced,
/// and no start of the put-back's own is recorded.
#[test]
fn a_start_that_installs_the_removed_service_meanwhile_keeps_it() {
    use crate::service::fake::FakeServices;
    use std::cell::Cell;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let (gateway, proxy) = gateway_and_proxy(&lab);
    let proxy_before = unit_now(&fake, &proxy).unwrap();
    *fake.refuse_stop.borrow_mut() = Some(proxy.as_str().to_owned());
    // Armed by step 6's removal of the gateway; fired once the put-back
    // asks what the proxy does, after it read what is installed.
    let armed = Rc::new(Cell::new(false));
    let arm = (Rc::clone(&armed), gateway.clone());
    *fake.on_stop.borrow_mut() = Some(Box::new(move |l| {
        if *l == arm.1 {
            arm.0.set(true);
        }
    }));
    let (manager, theirs) = (Rc::clone(&fake), gateway.clone());
    *fake.on_run_state.borrow_mut() = Some(Box::new(move |_| {
        if armed.replace(false) {
            manager.seed(theirs.as_str());
        }
    }));
    let starts_before = entries_of(&lab, "sandbox start");
    let rows_before = runtime_update_rows(&lab);

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_run_state.borrow_mut().take();
    fake.on_stop.borrow_mut().take();
    fake.refuse_stop.borrow_mut().take();
    let said = err.to_string();
    assert!(
        said.contains(&format!(
            "A command that ran meanwhile installed {gateway} again, which stays as it left it."
        )),
        "{said}"
    );
    assert!(!said.contains("were installed again ("), "{said}");
    assert!(
        said.contains(&format!(
            "reports {proxy} running, but may still be ending it"
        )),
        "{said}"
    );

    // The other start's gateway (a seeded unit: no arguments) is the one
    // installed; one stop of it, step 6's, and none of the proxy.
    let gateway_now = unit_now(&fake, &gateway).unwrap();
    assert!(gateway_now.args.is_empty(), "replaced: {gateway_now:?}");
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    assert_eq!(unit_now(&fake, &proxy).unwrap(), proxy_before);
    assert_eq!(entries_of(&lab, "sandbox start"), starts_before);
    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (_, message) = rows.last().unwrap().as_ref().unwrap();
    assert!(
        message.ends_with(&format!(
            "; {gateway} installed again by another command; {proxy} may still be stopping"
        )),
        "{message}"
    );
}

/// A failed step 6 removed the gateway and left the proxy being stopped,
/// so the put-back is to replace the proxy. Right after it read the proxy
/// stopping, another start replaces the proxy with one that runs. The
/// put-back asks again before it removes it, finds it running, and leaves
/// it: only the gateway is installed again. Running is all it sees: that
/// another command started it is not said, as the failed stop may simply
/// not have ended it.
#[test]
fn a_start_that_replaces_the_service_being_stopped_meanwhile_keeps_it() {
    use crate::service::fake::FakeServices;
    use std::cell::Cell;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let (gateway, proxy) = gateway_and_proxy(&lab);
    let gateway_before = unit_now(&fake, &gateway).unwrap();
    *fake.unfinished.borrow_mut() = Some(proxy.as_str().to_owned());
    let armed = Rc::new(Cell::new(false));
    let arm = (Rc::clone(&armed), gateway.clone());
    *fake.on_stop.borrow_mut() = Some(Box::new(move |l| {
        if *l == arm.1 {
            arm.0.set(true);
        }
    }));
    // After the put-back read the proxy being stopped: another start
    // removes it and installs its own, which runs.
    let (manager, theirs) = (Rc::clone(&fake), proxy.clone());
    *fake.on_run_state.borrow_mut() = Some(Box::new(move |l| {
        if *l == theirs && armed.replace(false) {
            manager.stopping.borrow_mut().retain(|s| *s != theirs);
            manager.started.borrow_mut().retain(|u| u.label != theirs);
            manager.seed(theirs.as_str());
        }
    }));

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_run_state.borrow_mut().take();
    fake.on_stop.borrow_mut().take();
    fake.unfinished.borrow_mut().take();
    let said = err.to_string();
    assert!(said.contains("still stopping"), "{said}");
    assert!(
        said.contains(&format!("were installed again ({gateway})")),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "The service manager reported {proxy} running when the update looked again, after the stop of it that failed: that stop may not have ended it, or another command or the manager may have started it again, which cannot be told apart, so it was left as it is, not stopped again"
        )),
        "{said}"
    );
    assert!(
        !said.contains(&format!("A command that ran meanwhile installed {proxy}")),
        "{said}"
    );

    // The other start's proxy stays, never stopped; the gateway is back.
    let proxy_now = unit_now(&fake, &proxy).unwrap();
    assert!(proxy_now.args.is_empty(), "replaced: {proxy_now:?}");
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    assert_eq!(unit_now(&fake, &gateway).unwrap(), gateway_before);
    // Seen running, every service is there: the sandbox is recorded
    // running, and the update can be run again as it is.
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        crate::model::sandbox::SandboxState::Running
    );
    assert!(
        said.ends_with(&format!(
            "Fix the cause, then run `enclos runtime update {}` again.",
            lab.name
        )),
        "{said}"
    );
}

/// Step 6 removes the gateway and strands the proxy (stopped, its unit
/// still installed), and another start installs the gateway before the
/// update looks again. The put-back leaves that gateway as it is, removes
/// the stopped proxy under its lock, and its install of the proxy is
/// refused: the refused proxy is said, per service, the sandbox recorded
/// failed, and nothing is removed for it, never the other start's gateway.
/// Step 6's stop of the gateway stands as done: the error and the audit
/// row say it, apart from the gateway being installed now.
#[test]
fn a_failed_put_back_removes_nothing_and_says_the_stop_another_start_undid() {
    use crate::service::fake::FakeServices;
    use std::cell::Cell;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let (gateway, proxy) = gateway_and_proxy(&lab);
    *fake.strand.borrow_mut() = Some(proxy.as_str().to_owned());
    *fake.strand_once.borrow_mut() = true;
    *fake.refuse.borrow_mut() = Some(proxy.as_str().to_owned());
    // Armed by step 6's removal of the gateway; fired by the next listing,
    // the update's own look at what is installed.
    let armed = Rc::new(Cell::new(false));
    let arm = (Rc::clone(&armed), gateway.clone());
    *fake.on_stop.borrow_mut() = Some(Box::new(move |l| {
        if *l == arm.1 {
            arm.0.set(true);
        }
    }));
    let (manager, theirs) = (Rc::clone(&fake), gateway.clone());
    *fake.on_installed.borrow_mut() = Some(Box::new(move || {
        if armed.replace(false) {
            manager.seed(theirs.as_str());
        }
    }));
    let removes_before = entries_of(&lab, "services removed");
    let rows_before = runtime_update_rows(&lab);

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_installed.borrow_mut().take();
    fake.on_stop.borrow_mut().take();
    fake.refuse.borrow_mut().take();
    let said = err.to_string();
    assert!(
        said.contains(&format!(
            "{proxy} could not be installed again (refused {proxy}): it was left as it is"
        )),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "The update stopped {gateway}, which a command that ran meanwhile installed again and which stays as it left it."
        )),
        "{said}"
    );
    assert!(!said.contains("stopped none"), "{said}");
    assert!(!said.contains("were installed again ("), "{said}");

    // Step 6 removed the gateway, the put-back the stopped proxy; the other
    // start's gateway (no arguments) stays, and nothing was removed after:
    // the refused proxy was never installed.
    assert_eq!(*fake.stopped.borrow(), [gateway.clone(), proxy.clone()]);
    let gateway_now = unit_now(&fake, &gateway).unwrap();
    assert!(gateway_now.args.is_empty(), "removed: {gateway_now:?}");
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        std::slice::from_ref(&gateway)
    );
    // Step 6's removal and the put-back's removal of the proxy; no undo.
    assert_eq!(entries_of(&lab, "services removed"), removes_before + 2);
    assert!(matches!(
        lab.engine.record(&lab.name).unwrap().state,
        crate::model::sandbox::SandboxState::Failed { reason } if reason.contains(&format!("could not install {proxy} (refused {proxy})"))
    ));
    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(
        message.ends_with(&format!(
            "; {proxy} was not installed again (refused {proxy}); stopped {gateway}, installed again since by another command"
        )),
        "{message}"
    );
}

/// Step 6 removes the gateway, then the proxy refuses its stop and runs.
/// Before the update's first look at what is installed, another command
/// installs the gateway again. Nothing is to be put back, but step 6's
/// stop of the gateway was done: the error and the audit row say so, and
/// say the gateway is installed again by that command, never that the
/// update stopped none of its services.
#[test]
fn a_stop_undone_before_the_first_recovery_listing_is_still_said_done() {
    use crate::service::fake::FakeServices;
    use std::cell::Cell;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let (gateway, proxy) = gateway_and_proxy(&lab);
    let proxy_before = unit_now(&fake, &proxy).unwrap();
    *fake.refuse_stop.borrow_mut() = Some(proxy.as_str().to_owned());
    // Armed by step 6's removal of the gateway; fired by the next listing,
    // the update's own first look at what is installed.
    let armed = Rc::new(Cell::new(false));
    let arm = (Rc::clone(&armed), gateway.clone());
    *fake.on_stop.borrow_mut() = Some(Box::new(move |l| {
        if *l == arm.1 {
            arm.0.set(true);
        }
    }));
    let (manager, theirs) = (Rc::clone(&fake), gateway.clone());
    *fake.on_installed.borrow_mut() = Some(Box::new(move || {
        if armed.replace(false) {
            manager.seed(theirs.as_str());
        }
    }));
    let starts_before = entries_of(&lab, "sandbox start");
    let rows_before = runtime_update_rows(&lab);

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_installed.borrow_mut().take();
    fake.on_stop.borrow_mut().take();
    fake.refuse_stop.borrow_mut().take();
    let said = err.to_string();
    assert!(
        said.contains(&format!(
            " The update stopped {gateway}, which a command that ran meanwhile installed again and which stays as it left it. The update stopped none of its other services as far as the service manager reports. The service manager reports {proxy} running"
        )),
        "{said}"
    );
    assert!(!said.contains("stopped none of its services"), "{said}");

    // Nothing was put back or stopped again: the other command's gateway
    // (no arguments) and the proxy as it ran.
    assert_eq!(entries_of(&lab, "sandbox start"), starts_before);
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    assert!(unit_now(&fake, &gateway).unwrap().args.is_empty());
    assert_eq!(unit_now(&fake, &proxy).unwrap(), proxy_before);
    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(
        message.ends_with(&format!(
            "; stopped {gateway}, installed again since by another command; {proxy} may still be stopping"
        )),
        "{message}"
    );
}

/// The sessions recorded open when step 6 removed the namespace holder, or
/// failed at its stop, are named, in the audit reason and in the error, as
/// ones that may be left in its network namespace, never as known to be
/// there or to run, with what to do; and why when they cannot be read. None
/// recorded open, nothing is said. Who installed the next namespace holder
/// plays no part.
#[test]
fn sessions_left_in_the_old_namespace_are_said() {
    use crate::engine::runtime::left_in_old_namespace;
    use crate::model::session::SessionId;
    let name: SandboxName = "home".parse().unwrap();
    let holder = crate::service::ServiceLabel::parse("enclos.0123abcd.home.holder").unwrap();
    let (mut reason, mut said) = (String::new(), String::new());
    left_in_old_namespace(&holder, true, Ok(&[]), &name, &mut reason, &mut said);
    assert!(reason.is_empty() && said.is_empty());
    let ids = [SessionId(4), SessionId(7)];
    left_in_old_namespace(&holder, true, Ok(&ids), &name, &mut reason, &mut said);
    assert_eq!(
        reason,
        format!(
            "; removed the namespace holder {holder}; sessions 4, 7, recorded open before then, may be left in its network namespace"
        )
    );
    assert_eq!(
        said,
        format!(
            " The update removed the namespace holder {holder}: a session that had joined its network namespace stays there, cut off from the proxy, whichever namespace holder runs now and whoever installed it (ADR 0039). Sessions 4, 7 were recorded open before then; whether each still runs, and which namespace it is in, was not checked: end them, or run `enclos sandbox stop home` then `enclos sandbox start home`."
        )
    );
    let (mut reason, mut said) = (String::new(), String::new());
    left_in_old_namespace(&holder, false, Ok(&ids[..1]), &name, &mut reason, &mut said);
    assert!(
        said.starts_with(&format!(
            " The update failed at the stop of the namespace holder {holder}, which may have ended it: "
        )),
        "{said}"
    );
    assert!(
        said.contains(" Session 4 was recorded open before then;"),
        "{said}"
    );
    let (mut reason, mut said) = (String::new(), String::new());
    left_in_old_namespace(
        &holder,
        true,
        Err("database is locked".into()),
        &name,
        &mut reason,
        &mut said,
    );
    assert!(
        reason.ends_with("could not be read (database is locked)"),
        "{reason}"
    );
    assert!(
        said.contains("which sessions are recorded open could not be read (database is locked)"),
        "{said}"
    );
}

/// Step 6 removed the gateway, which another command installed again, then
/// failed at the proxy's stop, and what the proxy does now cannot be read.
/// Nothing is known stopped, so nothing is put back, but what was seen
/// stands beside what could not be read: the gateway removed and installed
/// again since, which the update then says.
#[test]
fn a_step_six_left_unreadable_keeps_the_removed_one_installed_again() {
    use crate::engine::runtime::{StepSixLeft, Untouched, step_six_left};
    use crate::engine::service::Stops;
    use crate::service::{RunState, ServiceError, ServiceLabel};
    let a = ServiceLabel::parse("enclos.12345678.home.gateway").unwrap();
    let p = ServiceLabel::parse("enclos.12345678.home.proxy").unwrap();
    let before = [
        (a.clone(), Ok(RunState::Runs)),
        (p.clone(), Ok(RunState::Runs)),
    ];
    let stops = Stops {
        done: vec![a.clone()],
        failed: Some(p.clone()),
    };
    let unreadable = |_: &ServiceLabel| {
        Err(ServiceError {
            what: "no answer".into(),
        })
    };
    assert_eq!(
        step_six_left(&before, &stops, &[a.clone(), p.clone()], unreadable),
        StepSixLeft::CannotTell(
            ServiceError {
                what: "no answer".into()
            },
            Untouched {
                reinstalled: vec![a.clone()],
                ..Untouched::default()
            }
        )
    );
}

/// The last "sandbox start" entry: how it ended, and its message.
fn last_start_entry(lab: &Lab) -> (AuditResult, String) {
    lab.engine
        .audit(None)
        .unwrap()
        .into_iter()
        .filter(|e| e.intent.command == "sandbox start")
        .filter_map(|e| e.finished.map(|f| (f.outcome.result, f.outcome.message)))
        .next_back()
        .unwrap()
}

/// Step 6 removes the gateway and strands the proxy, whose process has
/// stopped. The put-back removes the stopped proxy under its lock, and its
/// install of the proxy, which comes first, is refused: the gateway is still
/// installed again, as it can run without it (its launch waits for the
/// proxy), and each service's result is said.
#[test]
fn a_put_back_whose_proxy_install_is_refused_still_puts_the_gateway_back() {
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let (gateway, proxy) = gateway_and_proxy(&lab);
    let gateway_before = unit_now(&fake, &gateway).unwrap();
    *fake.strand.borrow_mut() = Some(proxy.as_str().to_owned());
    *fake.strand_once.borrow_mut() = true;
    *fake.refuse.borrow_mut() = Some(proxy.as_str().to_owned());
    let rows_before = runtime_update_rows(&lab);

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.refuse.borrow_mut().take();
    let said = err.to_string();
    assert!(
        said.contains(&format!("were installed again ({gateway})")),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "{proxy} could not be installed again (refused {proxy})"
        )),
        "{said}"
    );

    // The gateway is back as it was; the proxy, refused, is not installed,
    // and nothing was stopped after the put-back's removal of the proxy.
    assert_eq!(unit_now(&fake, &gateway).unwrap(), gateway_before);
    assert!(unit_now(&fake, &proxy).is_none());
    assert_eq!(*fake.stopped.borrow(), [gateway.clone(), proxy.clone()]);
    assert!(matches!(
        lab.engine.record(&lab.name).unwrap().state,
        crate::model::sandbox::SandboxState::Failed { .. }
    ));
    let (result, message) = last_start_entry(&lab);
    assert_eq!(result, AuditResult::Failed);
    assert_eq!(
        message,
        format!("installed {gateway}; could not install {proxy} (refused {proxy})")
    );
    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (_, message) = rows.last().unwrap().as_ref().unwrap();
    assert!(
        message.ends_with(&format!(
            "; installed {gateway} again; {proxy} was not installed again (refused {proxy})"
        )),
        "{message}"
    );
}

/// The update reads the record and what is installed once, then looks
/// again just before step 6. Between the two, after its first read of the
/// record, a recovery records the sandbox failed with services of it
/// installed, as a put-back that left one out does. That stands: nothing is
/// stopped, the updater does not run, the run is in the audit log as failed,
/// and the next update is refused as for any sandbox recorded failed with
/// services installed.
#[test]
fn a_sandbox_recorded_failed_while_the_update_got_ready_is_not_stopped() {
    use crate::model::sandbox::SandboxState;
    use crate::service::fake::FakeServices;
    use std::cell::Cell;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed = lab.engine.installed_labels(&lab.name).unwrap();
    let reason = "start failed: could not install x (refused x)";
    // The update's first listing of the services comes after its read of
    // the record.
    let fired = Rc::new(Cell::new(false));
    let (once, db, sandbox) = (
        Rc::clone(&fired),
        lab.engine.layout.state_db(),
        lab.name.to_string(),
    );
    *fake.on_installed.borrow_mut() = Some(Box::new(move || {
        if !once.replace(true) {
            rusqlite::Connection::open(&db)
                .unwrap()
                .execute(
                    "UPDATE sandboxes SET state = 'failed', failed_reason = ?2 WHERE name = ?1",
                    rusqlite::params![sandbox, reason],
                )
                .unwrap();
        }
    }));
    let rows_before = runtime_update_rows(&lab);

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err()
        .to_string();
    fake.on_installed.borrow_mut().take();
    assert!(fired.get());
    assert!(err.contains("nothing was changed"), "{err}");
    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(lab.engine.installed_labels(&lab.name).unwrap(), installed);
    let log = std::fs::read_to_string(lab.engine.update_log(&lab.name)).unwrap_or_default();
    assert!(!log.contains("probe: updating"), "{log}");
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Failed {
            reason: reason.to_owned()
        }
    );
    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(message.contains("the updater did not run"), "{message}");

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err()
        .to_string();
    assert!(err.contains("is recorded failed"), "{err}");
    assert!(fake.stopped.borrow().is_empty());
}

/// The same with a stop recorded while the update got ready, its services
/// not yet removed: what the update read first no longer holds, so it stops
/// before step 6, with nothing stopped, and says the sandbox changed.
#[test]
fn a_sandbox_stopped_while_the_update_got_ready_is_left_to_that_stop() {
    use crate::model::sandbox::SandboxState;
    use crate::service::fake::FakeServices;
    use std::cell::Cell;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed = lab.engine.installed_labels(&lab.name).unwrap();
    let fired = Rc::new(Cell::new(false));
    let (once, db, sandbox) = (
        Rc::clone(&fired),
        lab.engine.layout.state_db(),
        lab.name.to_string(),
    );
    *fake.on_installed.borrow_mut() = Some(Box::new(move || {
        if !once.replace(true) {
            rusqlite::Connection::open(&db)
                .unwrap()
                .execute(
                    "UPDATE sandboxes SET state = 'stopped', failed_reason = NULL WHERE name = ?1",
                    [&sandbox],
                )
                .unwrap();
        }
    }));

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err()
        .to_string();
    fake.on_installed.borrow_mut().take();
    assert!(fired.get());
    assert!(err.contains("changed while the update got ready"), "{err}");
    assert!(err.contains("nothing was changed"), "{err}");
    assert!(
        fake.stopped.borrow().is_empty(),
        "{:?}",
        fake.stopped.borrow()
    );
    assert_eq!(lab.engine.installed_labels(&lab.name).unwrap(), installed);
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Stopped
    );
}

/// As above, and the put-back's write of the sandbox's record then fails,
/// after the manager took the gateway's install: the record still says
/// what it said before, so the update never says the sandbox is recorded
/// failed. It says the record could not be written, what the manager took
/// and refused, and to put the services back as a whole before an update.
#[test]
fn a_put_back_whose_record_cannot_be_written_never_says_it_is_recorded_failed() {
    use crate::model::sandbox::SandboxState;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let (gateway, proxy) = gateway_and_proxy(&lab);
    *fake.strand.borrow_mut() = Some(proxy.as_str().to_owned());
    *fake.strand_once.borrow_mut() = true;
    *fake.refuse.borrow_mut() = Some(proxy.as_str().to_owned());
    // Step 6 installs nothing: the gateway's install is the put-back's,
    // under its lock, before it writes the record.
    let (db, theirs) = (lab.engine.layout.state_db(), gateway.clone());
    *fake.on_start.borrow_mut() = Some(Box::new(move |l| {
        if *l == theirs {
            rusqlite::Connection::open(&db)
                .unwrap()
                .execute_batch(
                    "CREATE TRIGGER IF NOT EXISTS no_state_write BEFORE UPDATE OF state ON sandboxes
                     BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
                )
                .unwrap();
        }
    }));

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_start.borrow_mut().take();
    fake.refuse.borrow_mut().take();
    rusqlite::Connection::open(lab.engine.layout.state_db())
        .unwrap()
        .execute_batch("DROP TRIGGER no_state_write;")
        .unwrap();
    let said = err.to_string();
    assert!(
        said.contains(&format!(
            "The service manager took the install of {gateway} again"
        )),
        "{said}"
    );
    assert!(
        said.contains("the sandbox's record could not be written"),
        "{said}"
    );
    assert!(said.contains("disk full"), "{said}");
    assert!(
        said.contains(&format!(
            "{proxy} could not be installed again (refused {proxy})"
        )),
        "{said}"
    );
    assert!(!said.contains("is recorded failed"), "{said}");
    assert!(
        said.contains("run `enclos sandbox start home` to put its services back as a whole"),
        "{said}"
    );
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
    let rows = runtime_update_rows(&lab);
    let (_, message) = rows.last().unwrap().as_ref().unwrap();
    assert!(
        message.contains("the sandbox's record could not be written"),
        "{message}"
    );
}

/// Step 6 removes the gateway and strands the proxy; the put-back removes
/// the stopped proxy under its lock and installs it, then its install of
/// the gateway is refused. The proxy it installed stays: it is not removed
/// for the gateway's refusal, and each service's result is said.
///
/// Right after the put-back's proxy is installed, before the gateway's
/// install is refused, a unit of the same label replaces it (a seeded unit:
/// no arguments), as one another command installs would: units carry no
/// owner, so the replacement is there before any cleanup could look, and a
/// cleanup that stopped by label would end it. No stop is asked of it, by
/// the put-back or after it: the only stops of the proxy are step 6's,
/// which stranded it, and the put-back's removal of the stopped one under
/// its lock, both before the replacement.
#[test]
fn a_put_back_whose_gateway_install_is_refused_keeps_its_proxy_and_stops_no_replacement() {
    use crate::service::fake::FakeServices;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let (gateway, proxy) = gateway_and_proxy(&lab);
    *fake.strand.borrow_mut() = Some(proxy.as_str().to_owned());
    *fake.strand_once.borrow_mut() = true;
    *fake.refuse.borrow_mut() = Some(gateway.as_str().to_owned());
    // Armed once the put-back's proxy is installed: the other start runs
    // then, and every stop after it is counted.
    let replaced = Rc::new(Cell::new(false));
    let (manager, theirs, flag) = (Rc::clone(&fake), proxy.clone(), Rc::clone(&replaced));
    let put_back_proxy = Rc::new(RefCell::new(None));
    let ours = Rc::clone(&put_back_proxy);
    *fake.on_start.borrow_mut() = Some(Box::new(move |l| {
        if *l != theirs || flag.get() {
            return;
        }
        // Step 6 has not started anything: this is the put-back's.
        *ours.borrow_mut() = manager
            .started
            .borrow()
            .iter()
            .find(|u| u.label == theirs)
            .cloned();
        flag.set(true);
        manager.started.borrow_mut().retain(|u| u.label != theirs);
        manager.seed(theirs.as_str());
    }));
    let stops_after = Rc::new(RefCell::new(Vec::new()));
    let (after, armed) = (Rc::clone(&stops_after), Rc::clone(&replaced));
    *fake.on_stop.borrow_mut() = Some(Box::new(move |l| {
        if armed.get() {
            after.borrow_mut().push(l.clone());
        }
    }));
    let rows_before = runtime_update_rows(&lab);

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_start.borrow_mut().take();
    fake.on_stop.borrow_mut().take();
    fake.refuse.borrow_mut().take();
    let said = err.to_string();
    assert!(replaced.get(), "the put-back installed its proxy: {said}");
    let ours = put_back_proxy.borrow().clone().unwrap();
    assert!(!ours.args.is_empty(), "{ours:?}");
    assert!(
        said.contains(&format!("were installed again ({proxy})")),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "{gateway} could not be installed again (refused {gateway}): it was left as it is"
        )),
        "{said}"
    );
    assert!(!said.contains("cleaning up"), "{said}");
    assert!(!said.contains("undo"), "{said}");

    // No stop after the replacement, of any service; the proxy's stops are
    // step 6's (stranded: not in `stopped`) and the put-back's under its
    // lock, once.
    assert!(
        stops_after.borrow().is_empty(),
        "{:?}",
        stops_after.borrow()
    );
    let proxy_stops = fake
        .stopped
        .borrow()
        .iter()
        .filter(|l| **l == proxy)
        .count();
    assert_eq!(proxy_stops, 1, "{:?}", fake.stopped.borrow());
    let proxy_now = unit_now(&fake, &proxy).unwrap();
    assert!(proxy_now.args.is_empty(), "removed: {proxy_now:?}");
    assert!(unit_now(&fake, &gateway).is_none());
    let (result, message) = last_start_entry(&lab);
    assert_eq!(result, AuditResult::Failed);
    assert_eq!(
        message,
        format!("installed {proxy}; could not install {gateway} (refused {gateway})")
    );
    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (_, message) = rows.last().unwrap().as_ref().unwrap();
    assert!(
        message.ends_with(&format!(
            "; installed {proxy} again; {gateway} was not installed again (refused {gateway})"
        )),
        "{message}"
    );
}

/// The manager took the first
/// service's stop and had not finished it when the wait ended (systemd's
/// `deactivating`, launchd's bootout still loaded). That is not "not
/// stopped": its put-back is to replace it. The manager finishes the stop
/// on its own once the update read it, so under the put-back's lock it
/// reads stopped: it is removed there and every service installed again.
#[test]
fn a_step_six_stop_left_under_way_starts_the_services_again() {
    use crate::model::sandbox::SandboxState;
    use crate::service::fake::FakeServices;
    use crate::service::{RunState, ServiceManager};
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    let first = installed_before[0].clone();
    *fake.unfinished.borrow_mut() = Some(first.as_str().to_owned());
    *fake.unfinished_once.borrow_mut() = true;
    // Once read being stopped, the stop ends: the job is gone and the unit
    // still installed, as systemd's `inactive` once `deactivating` ends.
    let (manager, ending) = (Rc::clone(&fake), first.clone());
    *fake.on_run_state.borrow_mut() = Some(Box::new(move |l| {
        if *l == ending && manager.stopping.borrow().contains(l) {
            manager.stopping.borrow_mut().retain(|s| s != l);
            manager.unloaded.borrow_mut().push(l.clone());
        }
    }));
    let starts_before = entries_of(&lab, "sandbox start");
    let rows_before = runtime_update_rows(&lab);
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_run_state.borrow_mut().take();
    let said = err.to_string();
    assert!(said.contains("still stopping"), "{said}");
    assert!(said.contains("did not run"), "{said}");
    assert!(
        said.contains(&format!(
            "The services it was stopping were installed again ({first})"
        )),
        "{said}"
    );
    assert!(!said.contains("running again"), "{said}");
    assert!(!said.contains("stopped none"), "{said}");
    assert!(!said.contains("not started again"), "{said}");

    assert_eq!(entries_of(&lab, "sandbox start"), starts_before + 1);
    assert_eq!(
        lab.engine.installed_labels(&lab.name).unwrap(),
        installed_before
    );
    for label in &installed_before {
        assert_eq!(fake.run_state(label).unwrap(), RunState::Runs, "{label}");
    }
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
    let log = std::fs::read_to_string(lab.engine.update_log(&lab.name)).unwrap_or_default();
    assert!(!log.contains("probe: updating"), "{log}");

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(message.contains("still stopping"), "{message}");
    assert!(!message.contains("not started again"), "{message}");
}

/// The same with a stop that never finishes: under the put-back's lock the
/// unit still reads being stopped, so no stop is asked of it again and it
/// is not installed again. It is not said to be stopped or to run; the
/// error and the audit row say it was not started again and how to start
/// it.
#[test]
fn a_step_six_stop_that_never_finishes_says_how_to_start_the_services() {
    use crate::service::fake::FakeServices;
    use crate::service::{RunState, ServiceManager};
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let installed_before = lab.engine.installed_labels(&lab.name).unwrap();
    let first = installed_before[0].clone();
    *fake.unfinished.borrow_mut() = Some(first.as_str().to_owned());
    let rows_before = runtime_update_rows(&lab);
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("still stopping"), "{said}");
    assert!(said.contains("not started again"), "{said}");
    assert!(
        said.contains(&format!("`enclos sandbox start {}`", lab.name)),
        "{said}"
    );
    assert!(!said.contains("stopped none"), "{said}");
    assert!(!said.contains("running again"), "{said}");
    assert_eq!(fake.run_state(&first).unwrap(), RunState::Stopping);
    assert!(fake.stopped.borrow().is_empty(), "no stop asked again");

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(
        message.ends_with(&format!(
            "; {first} was not started again: it was still being stopped"
        )),
        "{message}"
    );
}

/// Step 6 removes the gateway, then the proxy's stop is left under way for
/// good, as when the manager never finishes ending it. The gateway, which
/// does not depend on the proxy's unit, is put back; the proxy is asked no
/// stop again, left as it is, and said to be still being stopped, with
/// how to start it once it has stopped. The sandbox is not whole, so it is
/// recorded failed, never running, and the update says to put its
/// services back as a whole first: the next update is refused until then,
/// and stops nothing.
#[test]
fn a_proxy_stop_that_never_finishes_still_puts_the_gateway_back() {
    use crate::model::sandbox::SandboxState;
    use crate::service::fake::FakeServices;
    use crate::service::{RunState, ServiceManager};
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let (gateway, proxy) = gateway_and_proxy(&lab);
    let gateway_before = unit_now(&fake, &gateway).unwrap();
    let proxy_before = unit_now(&fake, &proxy).unwrap();
    *fake.unfinished.borrow_mut() = Some(proxy.as_str().to_owned());
    let starts_before = entries_of(&lab, "sandbox start");
    let rows_before = runtime_update_rows(&lab);

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    let said = err.to_string();
    assert!(said.contains("still stopping"), "{said}");
    assert!(
        said.contains(&format!(
            "The services it was stopping were installed again ({gateway})"
        )),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "The service manager still reported {proxy} being stopped, so it was left as it is, not stopped again and not started again: once it has stopped, `enclos sandbox start {}` starts it.",
            lab.name
        )),
        "{said}"
    );
    assert!(
        !said.contains("Its services were not started again"),
        "{said}"
    );

    // Step 6 removed the gateway, and it is back as it was; the proxy got
    // the one stop step 6 asked, and still reads being stopped.
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    assert_eq!(unit_now(&fake, &gateway).unwrap(), gateway_before);
    assert_eq!(unit_now(&fake, &proxy).unwrap(), proxy_before);
    assert_eq!(fake.run_state(&proxy).unwrap(), RunState::Stopping);
    assert_eq!(entries_of(&lab, "sandbox start"), starts_before + 1);
    assert!(
        said.contains(&format!(
            "run `enclos sandbox start {}` to put its services back as a whole",
            lab.name
        )),
        "{said}"
    );
    assert!(
        !said.contains("Fix the cause, then run `enclos runtime update"),
        "{said}"
    );
    let SandboxState::Failed { reason } = lab.engine.record(&lab.name).unwrap().state else {
        panic!("not recorded failed");
    };
    assert!(
        reason.contains(&format!("left {proxy} as it is (still being stopped)")),
        "{reason}"
    );
    let (result, message) = last_start_entry(&lab);
    assert_eq!(result, AuditResult::Failed);
    assert_eq!(
        message,
        format!("installed {gateway}; left {proxy} as it is (still being stopped)")
    );
    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), rows_before.len() + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().as_ref().unwrap();
    assert_eq!(*result, AuditResult::Failed, "{rows:?}");
    assert!(
        message.ends_with(&format!(
            "; installed {gateway} again; {proxy} was not started again: it was still being stopped"
        )),
        "{message}"
    );

    // The next update is refused before anything is stopped.
    fake.stopped.borrow_mut().clear();
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err()
        .to_string();
    assert!(err.contains("is recorded failed"), "{err}");
    assert!(fake.stopped.borrow().is_empty(), "{:?}", fake.stopped);
    assert_eq!(unit_now(&fake, &gateway).unwrap(), gateway_before);
    fake.unfinished.borrow_mut().take();
}

/// The same, with another start replacing the proxy once the update read
/// it being stopped, by a unit that the manager still reports being stopped
/// (as launchd does from this process's own bootouts, which a unit of the
/// same label installed since does not clear). The replacement is never
/// stopped: it stays as that start left it, and the gateway is put back.
#[test]
fn a_replacement_that_reads_as_being_stopped_is_never_stopped() {
    use crate::service::fake::FakeServices;
    use std::cell::Cell;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let (gateway, proxy) = gateway_and_proxy(&lab);
    let gateway_before = unit_now(&fake, &gateway).unwrap();
    *fake.unfinished.borrow_mut() = Some(proxy.as_str().to_owned());
    let replaced = Rc::new(Cell::new(false));
    let (manager, theirs, once) = (Rc::clone(&fake), proxy.clone(), Rc::clone(&replaced));
    *fake.on_run_state.borrow_mut() = Some(Box::new(move |l| {
        if *l == theirs && !once.replace(true) {
            manager.started.borrow_mut().retain(|u| u.label != theirs);
            manager.seed(theirs.as_str());
        }
    }));

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_run_state.borrow_mut().take();
    fake.unfinished.borrow_mut().take();
    assert!(replaced.get());
    let said = err.to_string();
    assert!(
        said.contains(&format!("were installed again ({gateway})")),
        "{said}"
    );
    assert!(
        said.contains(&format!("still reported {proxy} being stopped")),
        "{said}"
    );
    // The other start's proxy (a seeded unit: no arguments) stays, never
    // stopped; the gateway is back.
    let proxy_now = unit_now(&fake, &proxy).unwrap();
    assert!(proxy_now.args.is_empty(), "replaced: {proxy_now:?}");
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    assert_eq!(unit_now(&fake, &gateway).unwrap(), gateway_before);
}

/// Step 6 removes the gateway and strands the proxy: stopped, its unit
/// still installed. Once the update read it stopped, the manager stops
/// answering what it does. Under the put-back's lock it is not taken for
/// stopped: it is asked no stop, left as it is and said so, and the gateway
/// is put back.
#[test]
fn a_service_whose_state_cannot_be_read_under_the_lock_is_never_stopped() {
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let (gateway, proxy) = gateway_and_proxy(&lab);
    let gateway_before = unit_now(&fake, &gateway).unwrap();
    let proxy_before = unit_now(&fake, &proxy).unwrap();
    *fake.strand.borrow_mut() = Some(proxy.as_str().to_owned());
    *fake.strand_once.borrow_mut() = true;
    // Armed by step 6's removal of the gateway, so that the read of the
    // proxy before step 6 answers; fired once the update read it after.
    let armed = Rc::new(std::cell::Cell::new(false));
    let arm = (Rc::clone(&armed), gateway.clone());
    *fake.on_stop.borrow_mut() = Some(Box::new(move |l| {
        if *l == arm.1 {
            arm.0.set(true);
        }
    }));
    let (manager, theirs) = (Rc::clone(&fake), proxy.clone());
    *fake.on_run_state.borrow_mut() = Some(Box::new(move |l| {
        if *l == theirs && armed.get() {
            *manager.refuse_status.borrow_mut() = true;
        }
    }));

    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err();
    fake.on_run_state.borrow_mut().take();
    fake.on_stop.borrow_mut().take();
    *fake.refuse_status.borrow_mut() = false;
    let said = err.to_string();
    assert!(
        said.contains(&format!("were installed again ({gateway})")),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "What {proxy} does could not be read (launchctl did not answer), so it was left as it is and not started again"
        )),
        "{said}"
    );
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    assert_eq!(unit_now(&fake, &proxy).unwrap(), proxy_before);
    assert!(fake.unloaded.borrow().contains(&proxy));
    assert_eq!(unit_now(&fake, &gateway).unwrap(), gateway_before);
    let rows = runtime_update_rows(&lab);
    let (_, message) = rows.last().unwrap().as_ref().unwrap();
    assert!(
        message.ends_with(&format!(
            "; installed {gateway} again; {proxy} was not started again: what it does could not be read (launchctl did not answer)"
        )),
        "{message}"
    );
}

/// What a failed step 6 left, for what the services were doing before it
/// and are now, including what the engine tests above cannot reach: a
/// state the manager could not give before step 6.
#[test]
fn what_a_failed_step_six_left_is_read_from_before_and_now() {
    use crate::engine::runtime::{Restore, StepSixLeft, Untouched, step_six_left};
    use crate::engine::service::Stops;
    use crate::service::{RunState, ServiceError, ServiceLabel};
    let a = ServiceLabel::parse("enclos.12345678.home.gateway").unwrap();
    let p = ServiceLabel::parse("enclos.12345678.home.proxy").unwrap();
    let none = Stops::default();
    let at = stops_at;
    let unknown = || {
        Err(ServiceError {
            what: "no answer".into(),
        })
    };
    let both = [a.clone(), p.clone()];
    let now_is = |state: RunState| move |_: &ServiceLabel| Ok(state);

    // Ran before, gone now: stopped, and put back. The one step 6 failed
    // at, which the manager reports running, is left running beside it,
    // not stopped again.
    let ran = [
        (a.clone(), Ok(RunState::Runs)),
        (p.clone(), Ok(RunState::Runs)),
    ];
    let only_p = std::slice::from_ref(&p);
    assert_eq!(
        step_six_left(&ran, &at(&[&a], &p), only_p, now_is(RunState::Runs)),
        restores(&[&a], None, Some(&p))
    );
    // Ran before, still installed and stopped, or being stopped: only that
    // one is put back, replaced, not the one after it, which step 6 did not
    // stop.
    for state in [RunState::Stopped, RunState::Stopping] {
        assert_eq!(
            step_six_left(&ran, &at(&[], &a), &both, now_is(state)),
            restores(&[], Some(&a), None),
            "{state:?}"
        );
    }
    // Still installed and asked no stop by step 6, stopped or being stopped
    // now (by hand, or on its own): not step 6's. Only the first, which
    // step 6 failed at and runs, may still be stopping.
    let a_runs_p_is = |state: RunState| {
        let p = p.clone();
        move |l: &ServiceLabel| match *l == p {
            true => Ok(state),
            false => Ok(RunState::Runs),
        }
    };
    for state in [RunState::Stopped, RunState::Stopping] {
        assert_eq!(
            step_six_left(&ran, &at(&[], &a), &both, a_runs_p_is(state)),
            StepSixLeft::NotStopped(Untouched {
                maybe_stopping: Some(a.clone()),
                removed_idle: Vec::new(),
                reinstalled: Vec::new(),
            }),
            "{state:?}"
        );
        // With no stop asked, none is step 6's.
        assert_eq!(
            step_six_left(&ran, &none, &both, now_is(state)),
            StepSixLeft::NotStopped(Untouched::default()),
            "{state:?}"
        );
    }
    // A mix: one stopped before and removed, one that ran and was removed,
    // and the proxy step 6 failed at, which runs. The stopped one is not put
    // back, only said; the proxy is left running.
    let h = ServiceLabel::parse("enclos.12345678.home.mail").unwrap();
    let mixed = [
        (a.clone(), Ok(RunState::Stopped)),
        (h.clone(), Ok(RunState::Runs)),
        (p.clone(), Ok(RunState::Runs)),
    ];
    assert_eq!(
        step_six_left(&mixed, &at(&[&a, &h], &p), only_p, now_is(RunState::Runs)),
        StepSixLeft::Stopped(Restore {
            absent: vec![h.clone()],
            left: Untouched {
                maybe_stopping: Some(p.clone()),
                removed_idle: vec![a.clone()],
                reinstalled: Vec::new(),
            },
            ..Restore::default()
        })
    );
    // Ran and runs: only the one whose stop failed is said to be perhaps
    // still stopping.
    assert_eq!(
        step_six_left(&ran, &at(&[], &a), &both, now_is(RunState::Runs)),
        StepSixLeft::NotStopped(Untouched {
            maybe_stopping: Some(a.clone()),
            ..Untouched::default()
        })
    );
    assert_eq!(
        step_six_left(&ran, &none, &both, now_is(RunState::Runs)),
        StepSixLeft::NotStopped(Untouched::default())
    );

    // Stopped before: nothing of it is step 6's, whatever it reads now,
    // and step 6 failed at it, not at the one after.
    let idle_first = [
        (a.clone(), Ok(RunState::Stopped)),
        (p.clone(), Ok(RunState::Runs)),
    ];
    let state_of = |stopped: RunState| {
        let a = a.clone();
        move |l: &ServiceLabel| match *l == a {
            true => Ok(stopped),
            false => Ok(RunState::Runs),
        }
    };
    assert_eq!(
        step_six_left(
            &idle_first,
            &at(&[], &a),
            &both,
            state_of(RunState::Stopped)
        ),
        StepSixLeft::NotStopped(Untouched::default())
    );
    let failing = |l: &ServiceLabel| match *l == a {
        true => unknown(),
        false => Ok(RunState::Runs),
    };
    assert_eq!(
        step_six_left(&idle_first, &at(&[], &a), &both, failing),
        StepSixLeft::NotStopped(Untouched::default())
    );
    // Stopped before and removed: said, with the next as the one that
    // failed.
    assert_eq!(
        step_six_left(&idle_first, &at(&[&a], &p), only_p, now_is(RunState::Runs)),
        StepSixLeft::NotStopped(Untouched {
            maybe_stopping: Some(p.clone()),
            removed_idle: vec![a.clone()],
            reinstalled: Vec::new(),
        })
    );

    // Not known before: gone is stopped; stopped now cannot be told from
    // stopped by hand; running now is running.
    let not_known = [(a.clone(), unknown()), (p.clone(), Ok(RunState::Runs))];
    assert_eq!(
        step_six_left(&not_known, &at(&[&a], &p), only_p, now_is(RunState::Runs)),
        restores(&[&a], None, Some(&p))
    );
    assert!(matches!(
        step_six_left(&not_known, &at(&[], &a), &both, state_of(RunState::Stopped)),
        StepSixLeft::CannotTell(e, _) if e.what == "no answer"
    ));
    assert_eq!(
        step_six_left(
            &not_known,
            &at(&[], &a),
            &both,
            state_of(RunState::Stopping)
        ),
        restores(&[], Some(&a), None)
    );
    // Not known before, stopped now, the one step 6 failed at after it
    // removed another: that other is put back, and this one, which may
    // have been stopped by hand, is left as it is and said.
    let three_not_known = [
        (h.clone(), Ok(RunState::Runs)),
        (a.clone(), unknown()),
        (p.clone(), Ok(RunState::Runs)),
    ];
    assert_eq!(
        step_six_left(
            &three_not_known,
            &at(&[&h], &a),
            &both,
            state_of(RunState::Stopped)
        ),
        StepSixLeft::Stopped(Restore {
            absent: vec![h.clone()],
            unsure: Some((
                a.clone(),
                ServiceError {
                    what: "no answer".into()
                }
            )),
            ..Restore::default()
        })
    );
    // Ran before, unreadable now: not known, unless another is known
    // stopped; then that other is put back, and this one left as it is.
    let unreadable = |_: &ServiceLabel| unknown();
    assert!(matches!(
        step_six_left(&ran, &at(&[], &a), &both, unreadable),
        StepSixLeft::CannotTell(..)
    ));
    assert_eq!(
        step_six_left(&ran, &at(&[&a], &p), only_p, unreadable),
        StepSixLeft::Stopped(Restore {
            absent: vec![a.clone()],
            unsure: Some((
                p.clone(),
                ServiceError {
                    what: "no answer".into()
                }
            )),
            ..Restore::default()
        })
    );
}

/// A failed step 6 that puts back `absent`, gone now, and `replace`,
/// stopped or being stopped, leaving `maybe_stopping` running as it is.
fn restores(
    absent: &[&crate::service::ServiceLabel],
    replace: Option<&crate::service::ServiceLabel>,
    maybe_stopping: Option<&crate::service::ServiceLabel>,
) -> crate::engine::runtime::StepSixLeft {
    use crate::engine::runtime::{Restore, StepSixLeft, Untouched};
    StepSixLeft::Stopped(Restore {
        absent: absent.iter().map(|l| (*l).clone()).collect(),
        replace: replace.cloned(),
        left: Untouched {
            maybe_stopping: maybe_stopping.cloned(),
            removed_idle: Vec::new(),
            reinstalled: Vec::new(),
        },
        unsure: None,
    })
}

/// The stops step 6 asked, `done` then the one that `failed`.
fn stops_at(
    done: &[&crate::service::ServiceLabel],
    failed: &crate::service::ServiceLabel,
) -> crate::engine::service::Stops {
    crate::engine::service::Stops {
        done: done.iter().map(|l| (*l).clone()).collect(),
        failed: Some(failed.clone()),
    }
}

/// Which services a failed step 6 stopped comes from the stops it asked,
/// never from which are gone now: a unit its failed stop removed is its
/// own, and one gone that it asked no stop of, or one it removed that is
/// installed again, is not.
#[test]
fn a_failed_step_six_counts_only_the_stops_it_asked() {
    use crate::engine::runtime::{StepSixLeft, Untouched, step_six_left};
    use crate::engine::service::Stops;
    use crate::service::{RunState, ServiceLabel};
    let a = ServiceLabel::parse("enclos.12345678.home.gateway").unwrap();
    let h = ServiceLabel::parse("enclos.12345678.home.mail").unwrap();
    let p = ServiceLabel::parse("enclos.12345678.home.proxy").unwrap();
    let runs = |_: &ServiceLabel| Ok(RunState::Runs);
    let ran = [
        (a.clone(), Ok(RunState::Runs)),
        (p.clone(), Ok(RunState::Runs)),
    ];
    let only_p = std::slice::from_ref(&p);

    // systemd removed the gateway's unit file, then failed at
    // `daemon-reload`: step 6 asked no stop of the proxy, which runs, so
    // only the gateway is put back.
    assert_eq!(
        step_six_left(&ran, &stops_at(&[], &a), only_p, runs),
        restores(&[&a], None, None)
    );
    // The same, the gateway stopped before the update: said, not put back.
    let idle_first = [
        (a.clone(), Ok(RunState::Stopped)),
        (p.clone(), Ok(RunState::Runs)),
    ];
    assert_eq!(
        step_six_left(&idle_first, &stops_at(&[], &a), only_p, runs),
        StepSixLeft::NotStopped(Untouched {
            maybe_stopping: None,
            removed_idle: vec![a.clone()],
            reinstalled: Vec::new(),
        })
    );

    // A later service removed by hand while step 6's first stop failed is
    // not counted as step 6's, gone or not.
    let three = [
        (a.clone(), Ok(RunState::Runs)),
        (h.clone(), Ok(RunState::Runs)),
        (p.clone(), Ok(RunState::Runs)),
    ];
    let a_and_p = [a.clone(), p.clone()];
    assert_eq!(
        step_six_left(&three, &stops_at(&[], &a), &a_and_p, runs),
        StepSixLeft::NotStopped(Untouched {
            maybe_stopping: Some(a.clone()),
            removed_idle: Vec::new(),
            reinstalled: Vec::new(),
        })
    );
    let a_stopping = |l: &ServiceLabel| match *l == a {
        true => Ok(RunState::Stopping),
        false => Ok(RunState::Runs),
    };
    assert_eq!(
        step_six_left(&three, &stops_at(&[], &a), &a_and_p, a_stopping),
        restores(&[], Some(&a), None)
    );
    // With no stop asked, one gone is not step 6's either.
    assert_eq!(
        step_six_left(&ran, &Stops::default(), only_p, runs),
        StepSixLeft::NotStopped(Untouched::default())
    );

    // One step 6 removed and installed again since, by another command,
    // stays as that command left it, and its stop stands as done: it is
    // never said not stopped.
    let all = [a.clone(), h.clone(), p.clone()];
    assert_eq!(
        step_six_left(&three, &stops_at(&[&a], &h), &all, a_stopping),
        StepSixLeft::NotStopped(Untouched {
            maybe_stopping: Some(h.clone()),
            removed_idle: Vec::new(),
            reinstalled: vec![a.clone()],
        })
    );
    // Stopped before step 6, removed, then installed again: nothing is said
    // of it, as of any stopped before that is installed.
    let idle_then_three = [
        (a.clone(), Ok(RunState::Stopped)),
        (h.clone(), Ok(RunState::Runs)),
        (p.clone(), Ok(RunState::Runs)),
    ];
    assert_eq!(
        step_six_left(&idle_then_three, &stops_at(&[&a], &h), &all, runs),
        StepSixLeft::NotStopped(Untouched {
            maybe_stopping: Some(h.clone()),
            ..Untouched::default()
        })
    );
}

/// A service the manager was already stopping just before step 6 is not
/// step 6's when it is still installed and step 6 asked no stop of it
/// (a failure before any stop, or one at an earlier service): whatever it
/// reads now, nothing is started again. When step 6 may have asked its
/// stop, or removed it, it counts as one that ran.
#[test]
fn a_service_being_stopped_before_step_six_counts_only_if_step_six_asked_its_stop() {
    use crate::engine::runtime::{StepSixLeft, Untouched, step_six_left};
    use crate::engine::service::Stops;
    use crate::service::{RunState, ServiceLabel};
    let none = Stops::default();
    let a = ServiceLabel::parse("enclos.12345678.home.gateway").unwrap();
    let p = ServiceLabel::parse("enclos.12345678.home.proxy").unwrap();
    let both = [a.clone(), p.clone()];
    let only_p = std::slice::from_ref(&p);
    let a_is = |state: RunState| {
        let a = a.clone();
        move |l: &ServiceLabel| match *l == a {
            true => Ok(state),
            false => Ok(RunState::Runs),
        }
    };
    let p_is = |state: RunState| {
        let p = p.clone();
        move |l: &ServiceLabel| match *l == p {
            true => Ok(state),
            false => Ok(RunState::Runs),
        }
    };

    // First, being stopped, and no stop asked: not step 6's.
    let stopping_first = [
        (a.clone(), Ok(RunState::Stopping)),
        (p.clone(), Ok(RunState::Runs)),
    ];
    for now in [RunState::Stopping, RunState::Stopped, RunState::Runs] {
        assert_eq!(
            step_six_left(&stopping_first, &none, &both, a_is(now)),
            StepSixLeft::NotStopped(Untouched::default()),
            "{now:?}"
        );
    }
    // After the one step 6 failed at, which runs: not step 6's either.
    let stopping_second = [
        (a.clone(), Ok(RunState::Runs)),
        (p.clone(), Ok(RunState::Stopping)),
    ];
    for now in [RunState::Stopping, RunState::Stopped] {
        assert_eq!(
            step_six_left(&stopping_second, &stops_at(&[], &a), &both, p_is(now)),
            StepSixLeft::NotStopped(Untouched {
                maybe_stopping: Some(a.clone()),
                removed_idle: Vec::new(),
                reinstalled: Vec::new(),
            }),
            "{now:?}"
        );
    }
    // The one step 6 may have asked to stop, ending or ended now: counted,
    // and put back alone.
    for now in [RunState::Stopping, RunState::Stopped] {
        assert_eq!(
            step_six_left(&stopping_first, &stops_at(&[], &a), &both, a_is(now)),
            restores(&[], Some(&a), None),
            "{now:?}"
        );
    }
    // Removed by step 6: counted, and put back beside the one it failed at,
    // which runs and is left so.
    assert_eq!(
        step_six_left(
            &stopping_first,
            &stops_at(&[&a], &p),
            only_p,
            a_is(RunState::Runs)
        ),
        restores(&[&a], None, Some(&p))
    );
}

#[test]
fn runtime_update_rows_counts_unfinished_matching_entries() {
    use crate::model::audit::Intent;
    let lab = Lab::new();
    let target = format!("{} {}", lab.name, RuntimeKind::Hermes);

    // One finished matching entry and one extra unfinished matching entry.
    {
        let lock = lab.engine.state.lock().unwrap();
        let finished = lab
            .engine
            .audit
            .begin(
                &lock,
                Intent {
                    by: alice(),
                    command: "runtime update".into(),
                    target: Some(target.clone()),
                },
            )
            .unwrap();
        lab.engine
            .audit
            .finish(finished, Outcome::failed("failed once"))
            .unwrap();
        let _unfinished = lab
            .engine
            .audit
            .begin(
                &lock,
                Intent {
                    by: alice(),
                    command: "runtime update".into(),
                    target: Some(target),
                },
            )
            .unwrap();
    }

    let rows = runtime_update_rows(&lab);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(
        rows,
        vec![Some((AuditResult::Failed, "failed once".to_owned())), None]
    );
}

#[test]
fn a_runtime_update_of_a_running_sandbox_without_services_is_not_called_stopped() {
    use crate::engine::ServicesAfter;
    use crate::model::sandbox::SandboxState;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(Rc::clone(&fake))));
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
    assert!(!lab.engine.has_services(&lab.name).unwrap());

    // F2: recorded running with nothing installed is what `runtime install`
    // or a `connect` leaves, and it is not a stopped sandbox.
    let rt = UpdatingRuntime {
        inner: TestRuntime::new(lab._dir.path(), INSTALLS),
        update_script: "echo 'probe: updating'".into(),
        version_script: "printf '9.9.9\\n' > \"$1\"".into(),
    };
    let end = done(
        lab.engine
            .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.succeeded);
    assert_eq!(end.services, ServicesAfter::NotInstalledRunning);
    assert_eq!(
        end.services.as_str(),
        "not installed (the sandbox runs without services)"
    );
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
    assert!(!lab.engine.has_services(&lab.name).unwrap());
    assert!(
        fake.started.borrow().is_empty(),
        "{:?}",
        fake.started.borrow()
    );
}

#[test]
fn a_runtime_update_refuses_no_runtime_and_pending_policy_without_auditing() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let audit_before = lab.audit();

    // No runtime installed.
    let err = lab
        .engine
        .update_runtime(&alice(), &lab.name, Confirm::Yes)
        .unwrap_err();
    assert!(err.to_string().contains("has no runtime yet"), "{err}");
    assert_eq!(lab.audit(), audit_before);

    // Install a runtime, then create a pending policy change with a live session.
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    let sleeping = super::sandbox::Sleeping::new();
    let mut session = super::sandbox::session_of(&lab.engine, &lab.name, sleeping.process());
    session.compiled = Some("/compiled/at-launch.sb".into());
    super::sandbox::put(&lab.engine, &session);
    let current = lab.engine.layout.read_policy(lab.name.as_str()).unwrap();
    let edited = format!("{current}\n[resources]\nopen_files = 512\n");
    let applied = done(
        lab.engine
            .policy_edit(&alice(), &lab.name, &current, &edited, Confirm::Ask)
            .unwrap(),
    );
    assert!(matches!(
        applied.outcome,
        crate::engine::ChangeOutcome::Pending(_)
    ));
    let audit_before_pending = lab.audit();

    let err = lab
        .engine
        .update_runtime(&alice(), &lab.name, Confirm::Yes)
        .unwrap_err();
    assert!(matches!(err, Error::PolicyPending { .. }), "{err}");
    assert_eq!(lab.audit(), audit_before_pending);
}

#[test]
fn a_runtime_update_moves_version_keeps_policy_and_restarts_services() {
    use crate::engine::ServicesAfter;
    use crate::model::runtime::RuntimeVersion;
    use crate::runtime::ServiceName;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(Rc::clone(&fake))));
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());

    // Record initial version 0.23.1 in state.db.
    let v_before = RuntimeVersion::new("0.23.1").unwrap();
    let lock = lab.engine.state.lock().unwrap();
    lab.engine
        .state
        .put_runtime_version(
            &lock,
            &lab.name,
            RuntimeKind::Hermes,
            &v_before,
            crate::model::now(),
        )
        .unwrap();
    drop(lock);

    let policy_before = lab.engine.policy(&lab.name).unwrap().version.version;
    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    fake.seed(gateway.as_str());

    let rt = UpdatingRuntime {
        inner: TestRuntime::new(lab._dir.path(), INSTALLS),
        update_script: "echo 'updating to 0.23.2'".into(),
        version_script: "printf '0.23.2\\n' > \"$1\"".into(),
    };
    let end = done(
        lab.engine
            .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.succeeded);
    assert!(end.updated);
    assert_eq!(end.before, Some(v_before));
    assert_eq!(end.after, Some(Ok(RuntimeVersion::new("0.23.2").unwrap())));
    assert_eq!(end.policy, policy_before);
    assert_eq!(end.services, ServicesAfter::StartedAgain);
    assert!(fake.stopped.borrow().contains(&gateway));
    assert!(fake.started.borrow().iter().any(|u| u.label == gateway));

    let audit = lab.audit();
    assert!(audit.contains("updated from 0.23.1 to 0.23.2"), "{audit}");
    let pos_remove = audit.rfind("services remove").unwrap();
    let pos_updater = audit.rfind("runtime updater").unwrap();
    let pos_start = audit.rfind("sandbox start").unwrap();
    let pos_update = audit.rfind("updated from 0.23.1 to 0.23.2").unwrap();
    assert!(pos_remove < pos_updater, "remove before updater:\n{audit}");
    assert!(pos_updater < pos_start, "updater before start:\n{audit}");
    assert!(
        pos_start < pos_update,
        "runtime update after start:\n{audit}"
    );

    // Second run with same version: updated == false, unchanged at 0.23.2.
    let end2 = done(
        lab.engine
            .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
            .unwrap(),
    );
    assert!(end2.succeeded);
    assert!(!end2.updated);
    assert_eq!(end2.before, Some(RuntimeVersion::new("0.23.2").unwrap()));
    assert_eq!(end2.after, Some(Ok(RuntimeVersion::new("0.23.2").unwrap())));
    assert!(lab.audit().contains("unchanged at 0.23.2"));
}

#[test]
fn a_runtime_update_of_a_stopped_sandbox_leaves_it_stopped_with_none_installed() {
    use crate::engine::ServicesAfter;
    use crate::model::sandbox::SandboxState;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(Rc::clone(&fake))));
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());

    done(
        lab.engine
            .stop_sandbox(&alice(), &lab.name, Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Stopped
    );
    assert!(!lab.engine.has_services(&lab.name).unwrap());

    let rt = UpdatingRuntime {
        inner: TestRuntime::new(lab._dir.path(), INSTALLS),
        update_script: "echo 'probe: updating'".into(),
        version_script: "printf '9.9.9\\n' > \"$1\"".into(),
    };
    let end = done(
        lab.engine
            .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.succeeded);
    assert_eq!(end.services, ServicesAfter::NotInstalled);
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Stopped
    );
    assert!(!lab.engine.has_services(&lab.name).unwrap());
    // `has_services` leaves the namespace holder out; the VM run found it
    // still installed at the reviewed head.
    assert!(!lab.engine.unit_installed(&lab.name, Unit::Holder).unwrap());
    // Including the proxy session the updater started for itself.
    let open = lab.engine.state.sessions(&lab.name, true).unwrap();
    assert!(open.is_empty(), "open sessions left behind: {open:?}");
}

#[test]
fn a_runtime_update_installs_no_services_for_a_sandbox_recorded_stopped() {
    use crate::engine::ServicesAfter;
    use crate::model::sandbox::SandboxState;
    use crate::runtime::ServiceName;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(Rc::clone(&fake))));
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());

    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    done(
        lab.engine
            .stop_sandbox(&alice(), &lab.name, Confirm::Yes)
            .unwrap(),
    );
    fake.started.borrow_mut().clear();
    fake.stopped.borrow_mut().clear();
    // This is the state a `sandbox stop` during the update's download or run
    // leaves, arranged without a second thread.
    fake.seed(gateway.as_str());
    assert!(lab.engine.has_services(&lab.name).unwrap());
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Stopped
    );

    let rt = UpdatingRuntime {
        inner: TestRuntime::new(lab._dir.path(), INSTALLS),
        update_script: "echo 'probe: updating'".into(),
        version_script: "printf '9.9.9\\n' > \"$1\"".into(),
    };
    let end = done(
        lab.engine
            .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.succeeded);
    assert_eq!(end.services, ServicesAfter::NotInstalled);
    assert!(fake.stopped.borrow().contains(&gateway));
    assert!(
        !fake.started.borrow().iter().any(|u| u.label == gateway),
        "{:?}",
        fake.started.borrow()
    );
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Stopped
    );
    assert!(!lab.engine.has_services(&lab.name).unwrap());
    // `has_services` leaves the namespace holder out; the VM run found it
    // still installed at the reviewed head.
    assert!(!lab.engine.unit_installed(&lab.name, Unit::Holder).unwrap());
    let open = lab.engine.state.sessions(&lab.name, true).unwrap();
    assert!(open.is_empty(), "open sessions left behind: {open:?}");
}

/// The plan shown by `--dry-run` and at confirmation must match how the
/// update leaves services. A stopped sandbox with stray units stays stopped,
/// while a running sandbox with services has those services restored.
#[test]
fn a_runtime_update_plan_promises_the_services_the_run_leaves() {
    use crate::engine::ServicesAfter;
    use crate::model::sandbox::SandboxState;
    use crate::runtime::ServiceName;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;

    #[derive(Debug, Clone, Copy)]
    enum Setup {
        StoppedWithStrayServices,
        RunningWithServices,
    }

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    for setup in [Setup::StoppedWithStrayServices, Setup::RunningWithServices] {
        let fake = Rc::new(FakeServices::default());
        let lab = Lab::with_services(Some(Box::new(Rc::clone(&fake))));
        done(lab.install(INSTALLS, Confirm::Yes).unwrap());
        let gateway = lab
            .engine
            .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
            .unwrap();
        let expected_state = match setup {
            Setup::StoppedWithStrayServices => {
                done(
                    lab.engine
                        .stop_sandbox(&alice(), &lab.name, Confirm::Yes)
                        .unwrap(),
                );
                SandboxState::Stopped
            }
            Setup::RunningWithServices => SandboxState::Running,
        };
        // `seed` installs the unit in `started`, which `has_services` reads:
        // clear first.
        fake.started.borrow_mut().clear();
        fake.stopped.borrow_mut().clear();
        fake.seed(gateway.as_str());
        assert!(lab.engine.has_services(&lab.name).unwrap(), "{setup:?}");
        assert_eq!(
            lab.engine.record(&lab.name).unwrap().state,
            expected_state,
            "{setup:?}"
        );
        let audit_before = lab.audit();

        // The exact engine call both `--dry-run` and the confirmation make.
        let Planned::DryRun(plan) = lab
            .engine
            .update_runtime(&alice(), &lab.name, Confirm::DryRun)
            .unwrap()
        else {
            panic!("{setup:?}: dry run did not return DryRun");
        };
        assert_eq!(lab.audit(), audit_before, "{setup:?}: dry run audited");
        assert_eq!(plan.changes.len(), 4, "{setup:?}: {:?}", plan.changes);
        assert!(
            plan.changes[0].contains("stop the services of sandbox"),
            "{setup:?}: {:?}",
            plan.changes
        );
        let last = plan.changes[3].clone();

        let rt = UpdatingRuntime {
            inner: TestRuntime::new(lab._dir.path(), INSTALLS),
            update_script: "echo 'probe: updating'".into(),
            version_script: "printf '9.9.9\\n' > \"$1\"".into(),
        };
        let end = done(
            lab.engine
                .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
                .unwrap(),
        );
        assert!(end.succeeded, "{setup:?}");
        let restarted = fake.started.borrow().iter().any(|u| u.label == gateway);
        assert!(fake.stopped.borrow().contains(&gateway), "{setup:?}");
        match setup {
            Setup::StoppedWithStrayServices => {
                assert_eq!(end.services, ServicesAfter::NotInstalled);
                assert!(!restarted, "{:?}", fake.started.borrow());
                assert_eq!(
                    last,
                    format!(
                        "keep sandbox {} stopped with no service installed",
                        lab.name
                    )
                );
                assert!(!last.contains("start the services"), "{last}");
            }
            Setup::RunningWithServices => {
                assert_eq!(end.services, ServicesAfter::StartedAgain);
                assert!(restarted, "{:?}", fake.started.borrow());
                assert_eq!(
                    last,
                    format!("start the services of sandbox {} again", lab.name)
                );
            }
        }
        assert_eq!(
            lab.engine.record(&lab.name).unwrap().state,
            expected_state,
            "{setup:?}"
        );
    }
}

#[test]
fn a_failed_runtime_update_keeps_previous_version_restarts_services_and_names_log() {
    use crate::engine::ServicesAfter;
    use crate::model::runtime::RuntimeVersion;
    use crate::runtime::ServiceName;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(Rc::clone(&fake))));
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());

    let v_before = RuntimeVersion::new("0.23.1").unwrap();
    let lock = lab.engine.state.lock().unwrap();
    lab.engine
        .state
        .put_runtime_version(
            &lock,
            &lab.name,
            RuntimeKind::Hermes,
            &v_before,
            crate::model::now(),
        )
        .unwrap();
    drop(lock);

    let gateway = lab
        .engine
        .label(&lab.name, Unit::Runtime(ServiceName::new("gateway")))
        .unwrap();
    fake.seed(gateway.as_str());

    let rt = UpdatingRuntime {
        inner: TestRuntime::new(lab._dir.path(), INSTALLS),
        update_script: "echo 'boom on stdout'; echo 'boom on stderr' >&2; exit 1".into(),
        version_script: "printf '0.23.2\\n' > \"$1\"".into(),
    };
    let end = done(
        lab.engine
            .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
            .unwrap(),
    );
    assert!(!end.succeeded);
    assert!(!end.updated);
    assert_eq!(end.before, Some(v_before.clone()));
    assert_eq!(end.after, None);
    assert_eq!(end.services, ServicesAfter::StartedAgain);
    assert!(fake.started.borrow().iter().any(|u| u.label == gateway));
    assert_eq!(
        lab.engine.state.runtime_version(&lab.name).unwrap(),
        Some((RuntimeKind::Hermes, v_before))
    );
    assert_eq!(end.log, lab.engine.update_log(&lab.name));
    let log_text = std::fs::read_to_string(&end.log).unwrap();
    assert!(log_text.contains("boom on stdout"), "{log_text}");
    assert!(log_text.contains("boom on stderr"), "{log_text}");
    // The stored message carries no `failed: ` of its own: `enclos audit
    // --text` puts it in front of a failed row (src/main.rs:606-613), and
    // before this the two together read `failed: failed: …`.
    assert!(
        lab.audit()
            .contains("message: \"the updater exited with 1; 0.23.1 stays\""),
        "{}",
        lab.audit()
    );
    assert!(
        !lab.audit().contains("failed: the updater"),
        "{}",
        lab.audit()
    );
}

#[test]
fn a_failed_update_is_worded_from_what_was_recorded() {
    use crate::engine::ServicesAfter;
    use crate::model::sandbox::SandboxState;
    use crate::service::fake::FakeServices;
    use std::rc::Rc;

    #[derive(Clone, Copy)]
    enum Setup {
        RunningWithServices,
        RunningWithoutServices,
        Stopped,
    }

    struct Row {
        name: &'static str,
        setup: Setup,
        expected_services: ServicesAfter,
        expected_str: &'static str,
        expected_state: SandboxState,
        expected_has_services: bool,
        mentions_stopped: bool,
    }

    let rows = [
        Row {
            name: "running with services",
            setup: Setup::RunningWithServices,
            expected_services: ServicesAfter::StartedAgain,
            expected_str: "started again",
            expected_state: SandboxState::Running,
            expected_has_services: true,
            mentions_stopped: false,
        },
        Row {
            name: "running without services",
            setup: Setup::RunningWithoutServices,
            expected_services: ServicesAfter::NotInstalledRunning,
            expected_str: "not installed (the sandbox runs without services)",
            expected_state: SandboxState::Running,
            expected_has_services: false,
            mentions_stopped: false,
        },
        Row {
            name: "stopped",
            setup: Setup::Stopped,
            expected_services: ServicesAfter::NotInstalled,
            expected_str: "not installed (the sandbox was stopped)",
            expected_state: SandboxState::Stopped,
            expected_has_services: false,
            mentions_stopped: true,
        },
    ];

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    for row in rows {
        let fake = Rc::new(FakeServices::default());
        let lab = Lab::with_services(Some(Box::new(Rc::clone(&fake))));
        done(lab.install(INSTALLS, Confirm::Yes).unwrap());
        match row.setup {
            Setup::RunningWithServices => {
                lab.engine.start_sandbox(&alice(), &lab.name).unwrap();
            }
            Setup::RunningWithoutServices => {}
            Setup::Stopped => {
                done(
                    lab.engine
                        .stop_sandbox(&alice(), &lab.name, Confirm::Yes)
                        .unwrap(),
                );
            }
        }

        let rt = UpdatingRuntime {
            inner: TestRuntime::new(lab._dir.path(), INSTALLS),
            update_script: "echo 'boom'; exit 1".into(),
            version_script: "printf '9.9.9\\n' > \"$1\"".into(),
        };
        let end = done(
            lab.engine
                .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
                .unwrap(),
        );

        assert!(!end.succeeded, "{}: updater should have failed", row.name);
        assert_eq!(end.services, row.expected_services, "{}", row.name);
        assert_eq!(end.services.as_str(), row.expected_str, "{}", row.name);
        assert_eq!(
            lab.engine.record(&lab.name).unwrap().state,
            row.expected_state,
            "{}",
            row.name
        );
        assert_eq!(
            lab.engine.has_services(&lab.name).unwrap(),
            row.expected_has_services,
            "{}",
            row.name
        );
        assert_eq!(
            end.services.as_str().contains("stopped"),
            row.mentions_stopped,
            "{}: {:?}",
            row.name,
            end.services.as_str()
        );
    }
}

#[test]
fn an_unreadable_version_after_update_keeps_previous_version() {
    use crate::model::runtime::RuntimeVersion;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());

    let v_before = RuntimeVersion::new("0.23.1").unwrap();
    let lock = lab.engine.state.lock().unwrap();
    lab.engine
        .state
        .put_runtime_version(
            &lock,
            &lab.name,
            RuntimeKind::Hermes,
            &v_before,
            crate::model::now(),
        )
        .unwrap();
    drop(lock);

    let rt = UpdatingRuntime {
        inner: TestRuntime::new(lab._dir.path(), INSTALLS),
        update_script: "echo 'updated ok'".into(),
        version_script: "exit 3".into(),
    };
    let end = done(
        lab.engine
            .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.succeeded);
    assert!(!end.updated);
    assert!(matches!(end.after, Some(Err(_))), "{:?}", end.after);
    // Unlike install, update keeps the version previously recorded.
    assert_eq!(
        lab.engine.state.runtime_version(&lab.name).unwrap(),
        Some((RuntimeKind::Hermes, v_before))
    );
}

#[test]
fn a_runtime_update_log_is_replaced_and_bounded_to_64_kib() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());

    let rt1 = UpdatingRuntime {
        inner: TestRuntime::new(lab._dir.path(), INSTALLS),
        update_script: "echo 'first-run-marker'".into(),
        version_script: "printf '0.23.1\\n' > \"$1\"".into(),
    };
    let end1 = done(
        lab.engine
            .update_runtime_with(&alice(), &lab.name, &rt1, Confirm::Yes)
            .unwrap(),
    );
    assert!(
        std::fs::read_to_string(&end1.log)
            .unwrap()
            .contains("first-run-marker")
    );

    // Second run writes > 80 KiB ending with a known tail marker.
    let rt2 = UpdatingRuntime {
        inner: TestRuntime::new(lab._dir.path(), INSTALLS),
        update_script: "i=0; while [ $i -lt 1200 ]; do printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\\n'; i=$((i+1)); done; printf 'tail-marker-end\\n'".into(),
        version_script: "printf '0.23.2\\n' > \"$1\"".into(),
    };
    let end2 = done(
        lab.engine
            .update_runtime_with(&alice(), &lab.name, &rt2, Confirm::Yes)
            .unwrap(),
    );
    let bytes = std::fs::read(&end2.log).unwrap();
    assert_eq!(bytes.len(), 64 * 1024, "log bounded to 64 KiB");
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains("first-run-marker"));
    assert!(text.ends_with("tail-marker-end\n"));
}

#[test]
fn unreachable_destinations_is_empty_in_public_mode_and_lists_removed_host_in_allowlist() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());

    // Default Lab uses `assistant` (public mode): every adapter host is reachable on 443.
    let missing_public = lab
        .engine
        .unreachable_destinations(&lab.name, &Hermes)
        .unwrap();
    assert!(
        missing_public.is_empty(),
        "public mode should have no missing destinations: {missing_public:?}"
    );

    // A person narrows the reach afterwards: allowlist mode, and an `allow`
    // list of every adapter host but `github.com` (A9's "a person denied
    // it") — the case `policy_missing` exists for. The sandbox's own
    // `policy.toml` is the last layer applied, so its `allow` replaces the
    // host the adapter's layer adds.
    let hosts: Vec<String> = crate::policy::file::PolicyFile::parse("hermes", Hermes.endpoints())
        .unwrap()
        .network
        .allow_add
        .into_iter()
        .filter(|h| h != "github.com")
        .collect();
    let allow_toml: Vec<String> = hosts.iter().map(|h| format!("\"{h}\"")).collect();
    let before_policy = lab.engine.layout.read_policy(lab.name.as_str()).unwrap();
    let policy_text = before_policy
        .replace("[network]\n", "[network]\nmode = \"allowlist\"\n")
        .replace(
            "allow_add = []",
            &format!("allow = [{}]", allow_toml.join(", ")),
        );
    assert!(
        policy_text.contains("mode = \"allowlist\"") && !policy_text.contains("\"github.com\""),
        "{policy_text}"
    );
    done(
        lab.engine
            .policy_edit(
                &alice(),
                &lab.name,
                &before_policy,
                &policy_text,
                Confirm::Yes,
            )
            .unwrap(),
    );
    let missing_allowlist = lab
        .engine
        .unreachable_destinations(&lab.name, &Hermes)
        .unwrap();
    assert_eq!(missing_allowlist, vec!["github.com".to_owned()]);
}

/// What a failed update says when services it ran are not all back: put
/// them back as a whole before the next update.
const REPAIR_FIRST: &str = "run `enclos sandbox start home` to put its services back as a whole, then run `enclos runtime update home` again";

/// Step 6 of an update of a running sandbox removes the gateway, then the
/// proxy refuses its stop, once; `fault`, run as it refuses, breaks what the
/// put-back needs next. Gives the lab, its updater, the manager, the
/// gateway, the proxy and what the update said.
fn a_recovery_broken_after_the_gateway_went(
    fault: impl Fn(&crate::service::fake::FakeServices) + 'static,
) -> (
    Lab,
    UpdatingRuntime,
    std::rc::Rc<crate::service::fake::FakeServices>,
    crate::service::ServiceLabel,
    crate::service::ServiceLabel,
    String,
) {
    use std::rc::Rc;
    let fake = Rc::new(crate::service::fake::FakeServices::default());
    let (lab, rt) = running_lab_with_services_and_updater(&fake);
    let (gateway, proxy) = gateway_and_proxy(&lab);
    *fake.refuse_stop.borrow_mut() = Some(proxy.as_str().to_owned());
    *fake.refuse_stop_once.borrow_mut() = true;
    let manager = Rc::downgrade(&fake);
    *fake.on_refused_stop.borrow_mut() = Some(Box::new(move |_| {
        if let Some(manager) = manager.upgrade() {
            fault(&manager);
        }
    }));
    let said = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err()
        .to_string();
    fake.on_refused_stop.borrow_mut().take();
    (lab, rt, fake, gateway, proxy, said)
}

/// An update asked at once after one that left the sandbox recorded failed
/// with services of it installed is refused, with nothing stopped or
/// installed and the updater not run.
fn an_update_at_once_is_refused(
    lab: &Lab,
    rt: &UpdatingRuntime,
    fake: &crate::service::fake::FakeServices,
) {
    let stopped = fake.stopped.borrow().clone();
    let units = fake.started.borrow().clone();
    let rows = runtime_update_rows(lab);
    let err = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, rt, Confirm::Yes)
        .unwrap_err()
        .to_string();
    assert!(err.contains("is recorded failed"), "{err}");
    assert!(err.contains("nothing was changed"), "{err}");
    assert_eq!(*fake.stopped.borrow(), stopped);
    assert_eq!(*fake.started.borrow(), units);
    assert_eq!(runtime_update_rows(lab), rows, "no update ran");
}

/// The sandbox's recorded failure reason, or a panic when it is not failed.
fn failed_reason(lab: &Lab) -> String {
    match lab.engine.record(&lab.name).unwrap().state {
        crate::model::sandbox::SandboxState::Failed { reason } => reason,
        other => panic!("not recorded failed: {other:?}"),
    }
}

/// The finished `runtime update` row of the run that just failed.
fn last_failed_update_row(lab: &Lab, rows_before: usize) -> String {
    let rows = runtime_update_rows(lab);
    assert_eq!(rows.len(), rows_before + 1, "{rows:?}");
    let (result, message) = rows.last().unwrap().clone().expect("a finished row");
    assert_eq!(result, AuditResult::Failed, "{message}");
    message
}

/// Step 6 removed the gateway and the proxy refused its stop; the first
/// listing of the recovery, which reads what is installed, then fails. It
/// cannot tell what to put back and installs nothing, but the gateway's
/// removal stands: the update records the sandbox failed, says so and says
/// to put its services back first, and the next update is refused.
#[test]
fn a_recovery_whose_first_listing_fails_records_the_sandbox_failed() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let rows_before = 0;
    let (lab, rt, fake, gateway, proxy, said) = a_recovery_broken_after_the_gateway_went(|m| {
        *m.refuse_installed.borrow_mut() = true;
        *m.refuse_installed_once.borrow_mut() = true;
    });
    assert!(
        said.contains(&format!("The update removed {gateway} before it failed.")),
        "{said}"
    );
    assert!(
        said.contains("Whether the update stopped its services could not be told"),
        "{said}"
    );
    assert!(
        said.contains("the service manager did not answer"),
        "{said}"
    );
    assert!(said.contains("The sandbox is recorded failed"), "{said}");
    assert!(said.contains(REPAIR_FIRST), "{said}");
    assert!(!said.contains("Fix the cause, then run"), "{said}");

    // The gateway is gone, the proxy as the refused stop left it.
    assert!(unit_now(&fake, &gateway).is_none());
    assert!(unit_now(&fake, &proxy).is_some());
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    let reason = failed_reason(&lab);
    assert!(reason.starts_with("runtime update failed"), "{reason}");
    assert!(
        reason.contains("the service manager did not answer"),
        "{reason}"
    );
    let message = last_failed_update_row(&lab, rows_before);
    assert!(
        message.contains(&format!("; removed {gateway}")),
        "{message}"
    );
    assert!(
        message.ends_with("; recorded the sandbox failed"),
        "{message}"
    );

    an_update_at_once_is_refused(&lab, &rt, &fake);
}

/// The same, the manager answering the listing but not what the proxy
/// does, the recovery's first read of a service's state after step 6: the
/// gateway is put back, the proxy left as it is, and the put-back records
/// the sandbox failed, as whether the proxy runs cannot be told. The person
/// is told to put the services back first, and the next update is refused.
#[test]
fn a_recovery_whose_first_status_read_fails_puts_the_gateway_back_and_records_it_failed() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let (lab, rt, fake, gateway, proxy, said) =
        a_recovery_broken_after_the_gateway_went(|m| *m.refuse_status.borrow_mut() = true);
    *fake.refuse_status.borrow_mut() = false;
    assert!(
        said.contains(&format!("were installed again ({gateway})")),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "Whether the update stopped {proxy} could not be told (launchctl did not answer)"
        )),
        "{said}"
    );
    assert!(said.contains(REPAIR_FIRST), "{said}");
    assert!(!said.contains("Fix the cause, then run"), "{said}");

    assert!(unit_now(&fake, &gateway).is_some());
    assert!(unit_now(&fake, &proxy).is_some());
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    let reason = failed_reason(&lab);
    assert!(
        reason.contains(&format!(
            "left {proxy} as it is (whether the update stopped it could not be told"
        )),
        "{reason}"
    );
    let message = last_failed_update_row(&lab, 0);
    assert!(
        message.contains(&format!("; installed {gateway} again")),
        "{message}"
    );

    an_update_at_once_is_refused(&lab, &rt, &fake);
}

/// The same, the recovery's start failing before it asks any install: the
/// manager has no login session. The put-back records nothing, so the
/// update records the sandbox failed, says so and says to put its services
/// back first, and the next update is refused.
#[test]
fn a_recovery_that_fails_before_its_first_install_records_the_sandbox_failed() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let (lab, rt, fake, gateway, proxy, said) =
        a_recovery_broken_after_the_gateway_went(|m| *m.refuse_available.borrow_mut() = true);
    *fake.refuse_available.borrow_mut() = false;
    assert!(
        said.contains("Its services were not started again ("),
        "{said}"
    );
    assert!(said.contains("launchd has no login session"), "{said}");
    assert!(said.contains("The sandbox is recorded failed"), "{said}");
    assert!(said.contains(REPAIR_FIRST), "{said}");
    assert!(!said.contains("Fix the cause, then run"), "{said}");

    assert!(unit_now(&fake, &gateway).is_none());
    assert!(unit_now(&fake, &proxy).is_some());
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    assert_eq!(fake.started.borrow().len(), 1, "nothing was installed");
    let reason = failed_reason(&lab);
    assert!(reason.starts_with("runtime update failed"), "{reason}");
    assert!(reason.contains("launchd has no login session"), "{reason}");
    let message = last_failed_update_row(&lab, 0);
    assert!(
        message.ends_with("; recorded the sandbox failed"),
        "{message}"
    );

    an_update_at_once_is_refused(&lab, &rt, &fake);
}

/// Step 6 removes the gateway and strands the proxy. The put-back removes
/// the stopped proxy under its lock, the manager takes that removal, and
/// the audit entry saying so cannot be opened. The proxy is not installed
/// again, so that no install follows a removal the log does not record, and
/// the update says it was removed. With `start_refused`, the put-back's own
/// entry cannot be opened either, so it installs nothing: the update still
/// says what became of the proxy, and records the sandbox failed itself.
fn a_put_back_removal_left_unrecorded(start_refused: bool) {
    use crate::service::fake::FakeServices;
    use std::rc::Rc;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let (mut lab, rt) = running_lab_with_services_and_updater(&fake);
    let refused = super::services::refusing_audit(&mut lab.engine);
    let (gateway, proxy) = gateway_and_proxy(&lab);
    *fake.strand.borrow_mut() = Some(proxy.as_str().to_owned());
    *fake.strand_once.borrow_mut() = true;
    // The stop that works of the proxy is the put-back's: step 6's strands
    // it.
    let (theirs, refuse) = (proxy.clone(), Rc::clone(&refused));
    *fake.on_stop.borrow_mut() = Some(Box::new(move |l| {
        if *l == theirs {
            refuse.borrow_mut().push("services removed");
            if start_refused {
                refuse.borrow_mut().push("sandbox start");
            }
        }
    }));
    let starts_before = entries_of(&lab, "sandbox start");

    let said = lab
        .engine
        .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
        .unwrap_err()
        .to_string();
    fake.on_stop.borrow_mut().take();
    refused.borrow_mut().clear();

    // Removed, by step 6 the gateway and by the put-back the proxy, which
    // is not installed again.
    assert_eq!(*fake.stopped.borrow(), [gateway.clone(), proxy.clone()]);
    assert!(unit_now(&fake, &proxy).is_none());
    assert!(
        said.contains(&format!(
            "{proxy}, stopped, was removed, then the audit entry of its removal could not be closed ("
        )),
        "{said}"
    );
    assert!(said.contains("so it was not installed again"), "{said}");
    assert!(said.contains("disk full"), "{said}");
    assert!(said.contains(REPAIR_FIRST), "{said}");
    assert!(!said.contains("Fix the cause, then run"), "{said}");
    failed_reason(&lab);
    let message = last_failed_update_row(&lab, 0);
    assert!(
        message.contains(&format!(
            "; {proxy} was removed and not installed again: the audit entry of its removal could not be closed"
        )),
        "{message}"
    );
    match start_refused {
        false => {
            assert!(unit_now(&fake, &gateway).is_some());
            assert!(
                said.contains(&format!("were installed again ({gateway})")),
                "{said}"
            );
            let (result, start) = last_start_entry(&lab);
            assert_eq!(result, AuditResult::Failed);
            assert!(
                start.contains(&format!("left {proxy} as it is (its unit was removed")),
                "{start}"
            );
            an_update_at_once_is_refused(&lab, &rt, &fake);
        }
        true => {
            assert!(unit_now(&fake, &gateway).is_none());
            assert_eq!(entries_of(&lab, "sandbox start"), starts_before);
            assert!(
                said.contains("Its services were not started again ("),
                "{said}"
            );
            assert!(said.contains("The sandbox is recorded failed"), "{said}");
            assert!(
                message.ends_with("; recorded the sandbox failed"),
                "{message}"
            );
        }
    }
}

#[test]
fn a_put_back_removal_whose_audit_entry_cannot_be_closed_is_not_installed_again() {
    a_put_back_removal_left_unrecorded(false);
}

#[test]
fn a_put_back_that_installs_nothing_still_says_the_removal_it_made() {
    a_put_back_removal_left_unrecorded(true);
}

/// An update of a stopped sandbox with no services looks at it again in its
/// lifecycle turn. Just then, an `exec` of the sandbox begins, from another
/// command's engine. Its session would record the sandbox running and be
/// ended by step 6, which acts on what the update read: so its start waits
/// for the turn, and it is recorded only once step 6 is done. It runs to
/// its own end, never ended by the update, and the sandbox is left running,
/// as its session records it.
#[test]
fn an_exec_begun_after_the_update_looked_again_waits_for_step_six() {
    use crate::model::plan::Planned;
    use crate::model::sandbox::SandboxState;
    use crate::model::session::SessionKind;
    use crate::service::fake::FakeServices;
    use std::cell::{Cell, RefCell};
    use std::ffi::OsString;
    use std::rc::Rc;
    use std::sync::mpsc;
    use std::time::Instant;
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let fake = Rc::new(FakeServices::default());
    let lab = Lab::with_services(Some(Box::new(Rc::clone(&fake))));
    done(lab.install(INSTALLS, Confirm::Yes).unwrap());
    done(
        lab.engine
            .stop_sandbox(&alice(), &lab.name, Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Stopped
    );
    assert!(!lab.engine.has_services(&lab.name).unwrap());
    let rt = UpdatingRuntime {
        inner: TestRuntime::new(lab._dir.path(), INSTALLS),
        update_script: "echo 'probe: updating'".into(),
        version_script: "printf '9.9.9\\n' > \"$1\"".into(),
    };

    type Exec = std::thread::JoinHandle<std::result::Result<i32, String>>;
    let exec: Rc<RefCell<Option<Exec>>> = Rc::default();
    let recorded_meanwhile = Rc::new(Cell::new(None));
    let turn = lab
        .engine
        .layout
        .run_dir()
        .join(format!("{}.lifecycle.lock", lab.name));
    let (layout, name, proxy) = (
        lab.engine.layout.clone(),
        lab.name.clone(),
        lab._dir.path().join("proxy.sh"),
    );
    let (slot, seen) = (Rc::clone(&exec), Rc::clone(&recorded_meanwhile));
    // A listing of the services in the update's lifecycle turn: the first
    // is its look again, after it read the record.
    *fake.on_installed.borrow_mut() = Some(Box::new(move || {
        if slot.borrow().is_some() {
            return;
        }
        let held = std::fs::OpenOptions::new()
            .write(true)
            .open(&turn)
            .is_ok_and(|f| matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
        if !held {
            return;
        }
        let (began_tx, began_rx) = mpsc::channel();
        let (theirs, sandbox, program) = (layout.clone(), name.clone(), proxy.clone());
        *slot.borrow_mut() = Some(std::thread::spawn(move || {
            let engine = super::engine_on(
                vec![Box::new(FakeBackend::available(BackendKind::Seatbelt))],
                theirs,
            )
            .with_services(Box::new(FakeServices::default()))
            .with_exe(program);
            began_tx.send(()).unwrap();
            // Open long enough to be seen, and for step 6 to end it.
            let command = ["sh", "-c", "sleep 1; exit 3"].map(OsString::from).to_vec();
            match engine.exec(&alice(), &sandbox, command, Confirm::Yes) {
                Ok(Planned::Done(end)) => Ok(end.exit),
                Ok(Planned::DryRun(_)) => Err("a dry run".to_owned()),
                Err(e) => Err(e.to_string()),
            }
        }));
        began_rx.recv().unwrap();
        // Long enough for the session to be recorded, were its start not
        // held back by the turn.
        let reader = super::engine_on(Vec::new(), layout.clone());
        let until = Instant::now() + Duration::from_millis(1500);
        let mut recorded = false;
        while !recorded && Instant::now() < until {
            recorded = reader
                .state
                .sessions(&name, true)
                .unwrap()
                .iter()
                .any(|s| s.kind == SessionKind::Exec);
            std::thread::sleep(Duration::from_millis(50));
        }
        seen.set(Some(recorded));
    }));

    let end = done(
        lab.engine
            .update_runtime_with(&alice(), &lab.name, &rt, Confirm::Yes)
            .unwrap(),
    );
    fake.on_installed.borrow_mut().take();
    let exited = exec
        .borrow_mut()
        .take()
        .expect("the exec began in the update's turn")
        .join()
        .unwrap();
    assert_eq!(
        recorded_meanwhile.get(),
        Some(false),
        "the exec's session was recorded before step 6"
    );
    assert_eq!(exited, Ok(3), "the exec ran to its own end");
    assert!(end.succeeded);
    assert_eq!(
        lab.engine.record(&lab.name).unwrap().state,
        SandboxState::Running
    );
}

/// Both refusals of a sandbox partly started limit "nothing was changed"
/// to the sandbox's logical state or runtime update, and keep their way
/// back as it was.
#[test]
fn a_partly_started_refusal_says_what_it_left_unchanged() {
    use crate::engine::runtime::refuse_partly_started;
    use crate::engine::service::not_all_put_back;
    use crate::model::sandbox::SandboxState;
    let name: SandboxName = "home".parse().unwrap();
    let scoped = "so it was not updated and nothing was changed in the sandbox's logical state or runtime update: ";
    let way_back = "Run `enclos sandbox start home` to put its services back as a whole, or `enclos sandbox stop home` to remove them, then run `enclos runtime update home` again.";
    let awaiting = not_all_put_back("x was not installed again");
    let failed = SandboxState::Failed {
        reason: "start failed: could not install x (refused x)".to_owned(),
    };
    let refused = [
        (&awaiting, false, "is recorded failed ("),
        (&awaiting, true, "is recorded failed ("),
        (&failed, true, ") with services of it installed, "),
    ];
    for (state, installed, says) in refused {
        let err = refuse_partly_started(&name, state, installed)
            .unwrap_err()
            .to_string();
        assert!(err.starts_with("sandbox home "), "{err}");
        assert!(err.contains(says), "{err}");
        assert!(err.contains(scoped), "{err}");
        assert!(!err.contains("nothing was changed:"), "{err}");
        assert!(err.ends_with(way_back), "{err}");
    }
    assert!(refuse_partly_started(&name, &failed, false).is_ok());
    assert!(refuse_partly_started(&name, &SandboxState::Stopped, true).is_ok());
    assert!(refuse_partly_started(&name, &SandboxState::Running, true).is_ok());
}

fn snapshot_tree(
    root: &Path,
) -> std::collections::BTreeMap<PathBuf, std::result::Result<Vec<u8>, (u64, u32, u64)>> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn walk(
        base: &Path,
        dir: &Path,
        out: &mut std::collections::BTreeMap<
            PathBuf,
            std::result::Result<Vec<u8>, (u64, u32, u64)>,
        >,
    ) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap())
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                walk(base, &path, out);
            } else if ft.is_file() {
                let rel = path.strip_prefix(base).unwrap().to_path_buf();
                let value = match std::fs::read(&path) {
                    Ok(bytes) => Ok(bytes),
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        let meta = std::fs::symlink_metadata(&path).unwrap();
                        Err((meta.len(), meta.permissions().mode(), meta.ino()))
                    }
                    Err(e) => panic!("reading {}: {e}", path.display()),
                };
                out.insert(rel, value);
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// Child helper spawned by
/// `an_interrupted_install_killed_after_spawn_guides_new_sandbox_and_leaves_old_files_unchanged`.
/// Skips immediately unless `ENCLOS_KILL_AFTER_SPAWN_LAYOUT` is set.
#[test]
fn kill_after_spawn_child_helper() {
    let Ok(layout_root) = std::env::var("ENCLOS_KILL_AFTER_SPAWN_LAYOUT") else {
        return;
    };
    let proxy = PathBuf::from(std::env::var("ENCLOS_KILL_AFTER_SPAWN_PROXY").unwrap());
    let script_dir = PathBuf::from(std::env::var("ENCLOS_KILL_AFTER_SPAWN_DIR").unwrap());
    let name: SandboxName = std::env::var("ENCLOS_KILL_AFTER_SPAWN_SANDBOX")
        .unwrap()
        .parse()
        .unwrap();
    let engine = super::engine_on(
        vec![Box::new(FakeBackend::available(BackendKind::Seatbelt))],
        crate::layout::Layout::at(PathBuf::from(layout_root)),
    )
    .with_exe(proxy);
    let hang_after_spawn = "#!/bin/sh\n\
printf 'partial-bytes-from-killed-installer\\n' > \"$HOME/partial-install.txt\"\n\
printf '%s\\n' \"$$\" > \"$HOME/installer-spawned.part\"\n\
mv \"$HOME/installer-spawned.part\" \"$HOME/installer-spawned\"\n\
exec /bin/sleep 60\n";
    let runtime = TestRuntime::new(&script_dir, hang_after_spawn);
    let _ = engine.install_runtime_with(&alice(), &name, &runtime, Confirm::Yes);
}

/// Real process kill (SIGKILL) after the fixture installer spawns leaves the
/// interrupted-install marker on disk; the next use stops with the supported
/// new-sandbox guidance, installing into a new uniquely named sandbox with a
/// fixture runtime succeeds, and every file in the old sandbox remains
/// byte-for-byte unchanged. Uses a fixture runtime (never a real runtime
/// installer).
#[test]
fn an_interrupted_install_killed_after_spawn_guides_new_sandbox_and_leaves_old_files_unchanged() {
    use std::os::unix::process::ExitStatusExt;
    use std::time::{Duration, Instant};

    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let sentinel = lab.home.join("user-notes.txt");
    std::fs::write(&sentinel, b"keep-me-byte-for-byte\n").unwrap();

    let script_dir = lab._dir.path().join("child-runtime");
    std::fs::create_dir_all(&script_dir).unwrap();
    let layout_root = lab.engine.layout.data().to_path_buf();
    let proxy = lab._dir.path().join("proxy.sh");

    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "engine::tests::runtime::kill_after_spawn_child_helper",
            "--nocapture",
        ])
        .env("ENCLOS_KILL_AFTER_SPAWN_LAYOUT", &layout_root)
        .env("ENCLOS_KILL_AFTER_SPAWN_PROXY", &proxy)
        .env("ENCLOS_KILL_AFTER_SPAWN_DIR", &script_dir)
        .env("ENCLOS_KILL_AFTER_SPAWN_SANDBOX", lab.name.as_str())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let spawned_file = lab.home.join("installer-spawned");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !spawned_file.is_file() {
        assert!(
            Instant::now() < deadline,
            "fixture installer did not spawn in time"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let installer_pid: i32 = std::fs::read_to_string(&spawned_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    // Real SIGKILL of the enclos process after the installer has spawned.
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(
        status.signal(),
        Some(9),
        "expected SIGKILL (9), got status {status:?}"
    );

    // Clean up the sleeping fixture installer so no process leaks.
    let _ = std::process::Command::new("/bin/kill")
        .args(["-9", &installer_pid.to_string()])
        .status();

    let old_dir = lab.engine.layout.sandbox_dir(lab.name.as_str());
    assert!(
        old_dir.join("install-in-progress").is_file(),
        "expected durable install-in-progress marker after SIGKILL"
    );
    assert!(lab.home.join("partial-install.txt").is_file());
    let before = snapshot_tree(&old_dir);

    // Next use (both normal install and --dry-run) must stop and emit the
    // exact supported new-sandbox guidance.
    let expected_guidance =
        crate::engine::interrupted_install_guidance(&lab.name, RuntimeKind::Hermes);
    for confirm in [Confirm::DryRun, Confirm::Yes] {
        let err = lab
            .install(INSTALLS, confirm)
            .expect_err("next install after SIGKILL must stop");
        let said = err.to_string();
        assert!(said.contains(&expected_guidance), "{said}");
        assert!(said.contains("Leave sandbox home untouched and do not remove it."));
        assert!(said.contains("`enclos sandbox show home`"));
        assert!(said.contains("`enclos policy show home`"));
        assert!(said.contains("carries over none of home's policy, secrets, or files"));
        assert!(said.contains("`enclos sandbox create <new-sandbox> --template <template>`"));
        assert!(said.contains("`enclos runtime install hermes --sandbox <new-sandbox>`"));
        assert!(said.contains("not a replacement"));
        assert!(said.contains("designed separately"));
        assert!(!said.contains("sandbox rm"), "{said}");
        assert!(!said.contains("--yes"), "{said}");
    }

    // Follow the guidance: inspect old sandbox backend/policy, create a new
    // uniquely named sandbox, and install the fixture runtime there.
    let old_view = lab.engine.show_sandbox(&lab.name).unwrap();
    let _old_policy = lab.engine.policy(&lab.name).unwrap();
    let fresh_name: SandboxName = "fresh-lab".parse().unwrap();
    done(
        lab.engine
            .create_sandbox(
                &alice(),
                crate::engine::SandboxSpec {
                    name: fresh_name.clone(),
                    backend: old_view.record.backend,
                    template: old_view.record.created_from,
                },
                Confirm::Yes,
            )
            .unwrap(),
    );
    let working = TestRuntime::new(lab._dir.path(), INSTALLS);
    let end = done(
        lab.engine
            .install_runtime_with(&alice(), &fresh_name, &working, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.installed);
    assert_eq!(
        lab.engine.runtime(&fresh_name).unwrap(),
        Some(RuntimeKind::Hermes)
    );

    // Every file in the old sandbox must be byte-for-byte unchanged.
    let after = snapshot_tree(&old_dir);
    assert_eq!(
        after, before,
        "old sandbox files changed after next-use guidance and new-sandbox install"
    );
    assert_eq!(lab.runtime(), None);
}

/// A sandbox marked with a durable `install-in-progress` marker must be
/// refused with shared guidance before any mutation in install (including
/// legacy policy recovery and pending-policy short-circuit), start, session
/// activation (`connect`/`exec`), and update.
#[test]
fn marked_sandbox_blocks_install_start_sessions_and_update_without_mutation() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let current = lab
        .engine
        .policy(&lab.name)
        .unwrap()
        .snapshot
        .inputs
        .enclos_version;
    // Sets up both a legacy interrupted install policy AND a pending policy to
    // ensure neither legacy policy recovery nor PolicyPending short-circuit
    // runs ahead of the durable interrupted-install marker.
    let _ = interrupted_with_pending(&lab, &current);

    let old_dir = lab.engine.layout.sandbox_dir(lab.name.as_str());
    std::fs::write(
        old_dir.join("install-in-progress"),
        "runtime=openclaw\ninstance_id=test\nattempt_id=test\n",
    )
    .unwrap();

    let before_files = snapshot_tree(&old_dir);
    let before_policy = lab.engine.policy(&lab.name).unwrap();
    assert!(before_policy.snapshot.inputs.adapter.is_some());
    assert!(before_policy.pending.is_some());

    let expected = crate::engine::interrupted_install_guidance(&lab.name, RuntimeKind::OpenClaw);
    let runtime = TestOpenClaw::new(lab._dir.path());

    // Install (DryRun and Yes) must stop with shared guidance, without
    // returning PolicyPending and without revoking legacy policy.
    for confirm in [Confirm::DryRun, Confirm::Yes] {
        let err = lab
            .engine
            .install_runtime_with(&alice(), &lab.name, &runtime, confirm)
            .unwrap_err();
        let said = err.to_string();
        assert!(said.contains(&expected), "{confirm:?}: {said}");
        assert!(!matches!(err, Error::PolicyPending { .. }), "{err:?}");
    }

    // Start must stop with shared guidance.
    let err = lab.engine.start_sandbox(&alice(), &lab.name).unwrap_err();
    assert!(err.to_string().contains(&expected), "{err}");

    // Session activation (connect and exec, DryRun and Yes) must stop with
    // shared guidance and must not revoke legacy policy or mark sandbox Failed.
    for confirm in [Confirm::DryRun, Confirm::Yes] {
        let err = lab
            .engine
            .connect(&alice(), &lab.name, vec!["/usr/bin/true".into()], confirm)
            .unwrap_err();
        assert!(
            err.to_string().contains(&expected),
            "connect {confirm:?}: {err}"
        );
        let err = lab
            .engine
            .exec(&alice(), &lab.name, vec!["/usr/bin/true".into()], confirm)
            .unwrap_err();
        assert!(
            err.to_string().contains(&expected),
            "exec {confirm:?}: {err}"
        );
    }

    // Update preflight and update (DryRun and Yes) must stop with shared guidance.
    let err = lab.engine.update_preflight(&lab.name).unwrap_err();
    assert!(err.to_string().contains(&expected), "preflight: {err}");
    for confirm in [Confirm::DryRun, Confirm::Yes] {
        let err = lab
            .engine
            .update_runtime(&alice(), &lab.name, confirm)
            .unwrap_err();
        assert!(
            err.to_string().contains(&expected),
            "update {confirm:?}: {err}"
        );
    }

    // Nothing was mutated: files, active policy (including legacy adapter),
    // pending policy, and sandbox state are unchanged.
    assert_eq!(snapshot_tree(&old_dir), before_files);
    let after_policy = lab.engine.policy(&lab.name).unwrap();
    assert_eq!(after_policy.version, before_policy.version);
    assert!(after_policy.snapshot.inputs.adapter.is_some());
    assert!(after_policy.pending.is_some());
    assert_eq!(lab.runtime(), None);
}

/// When an interrupted (signal/timeout) installer also hits a cleanup failure,
/// the returned CleanupFailed error includes the shared guidance and does not
/// promise an in-place retry, while preserving the durable marker.
#[test]
fn interrupted_install_cleanup_failure_includes_shared_guidance_without_in_place_retry() {
    let _turn = HOST_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let mut lab = Lab::new();
    let runtime = TestOpenClaw::new(lab._dir.path());
    let record = lab.engine.fresh_install_record(&lab.name);
    lab.engine.audit = Box::new(FinishFailingAudit {
        inner: crate::audit::jsonl::JsonlAuditLog::new(lab.engine.layout.audit_log()),
        failed: "runtime install failed",
        entry: std::cell::Cell::new(None),
        done: std::cell::Cell::new(false),
    });
    let mut ops = crate::engine::runtime::FreshInstallOps::real();
    ops.installer_command = Some(Box::new(|_| {
        SandboxCommand::from_words(&["/bin/sh", "-c", "kill -KILL $$"])
    }));
    let err = lab
        .engine
        .install_runtime_with_ops(&alice(), &lab.name, &runtime, Confirm::Yes, &mut ops)
        .unwrap_err();
    drop(ops);
    assert!(matches!(err, Error::CleanupFailed { .. }), "{err:?}");
    let said = err.to_string();
    let expected = crate::engine::interrupted_install_guidance(&lab.name, RuntimeKind::OpenClaw);
    assert!(said.contains(&expected), "{said}");
    assert!(said.contains(&record.display().to_string()), "{said}");
    assert!(
        !said.contains("runs the installer again"),
        "interrupted cleanup failure must not promise in-place retry: {said}"
    );
    assert!(
        lab.engine
            .layout
            .sandbox_dir(lab.name.as_str())
            .join("install-in-progress")
            .is_file(),
        "signalled install with cleanup failure must preserve durable marker"
    );
}
