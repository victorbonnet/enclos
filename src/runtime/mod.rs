//! Runtime adapters (design §9): what each runtime needs from enclos, as
//! data and commands. The commands enclos runs (the installer and the
//! agent commands) run inside the sandbox, never on the host: they are
//! [`SandboxCommand`]s, which only the engine's session code can start.
//! `login` and `talk` are text enclos shows, never runs (ADR 0024).

pub mod commands;
pub mod hermes;
pub mod home;
pub mod openclaw;
pub mod settings;
pub mod task_board;

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

pub use crate::lifecycle::process::Signal;
use crate::model::agent::AgentName;
use crate::model::channel::{Channel, ChannelUser};
use crate::model::runtime::RuntimeKind;
use crate::model::sandbox::BackendKind;
pub use home::HomePath;

/// An installer enclos downloads on the host and runs inside the sandbox,
/// whatever version the runtime serves (ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installer {
    pub url: String,
    /// The arguments it runs with, after the downloaded file.
    pub args: Vec<String>,
}

/// The runtime's own updater, run in the sandbox by `enclos runtime update`,
/// in order (ADR 0074).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeUpdate {
    /// Whether the update runs the adapter's installer as served, staged as
    /// `runtime install` stages it (ADR 0029).
    pub installer: bool,
    /// The runtime's own commands after it, in order.
    pub commands: Vec<SandboxCommand>,
}

/// How a runtime consumer reads its protected secrets file. The filenames
/// stay the layout's `.env` and `<agent>.env`; the declared format, not the
/// extension, determines their contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretFileFormat {
    /// Quoted dotenv with escaped backslashes/quotes and no interpolation.
    EscapedDotenv,
    /// Quoted dotenv whose consumer removes quotes without unescaping.
    QuotedDotenv,
    /// An object from variable names to exact JSON string values.
    Json,
}

/// Protected-file delivery for a runtime's services. `None` for the
/// variable means native settings already name the absolute file paths;
/// the service receives no secret value in its startup environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretFiles {
    pub folder_variable: Option<&'static str>,
    pub sandbox: SecretFileFormat,
    pub agent: SecretFileFormat,
}

/// Which active policy grant supplies a setting's secret reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretTarget {
    Sandbox,
    Agent,
}

/// A file the adapter puts in the sandbox home, relative to it: a plain
/// relative path, no `..`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeFile {
    pub path: &'static str,
    pub contents: &'static str,
    pub executable: bool,
}

impl HomeFile {
    /// Whether `path` stays inside the home: relative, with no `..` and no
    /// empty component.
    pub fn path_is_inside_home(&self) -> bool {
        !self.path.is_empty()
            && !self.path.starts_with('/')
            && self
                .path
                .split('/')
                .all(|c| !c.is_empty() && c != "." && c != "..")
    }
}

/// The runtime's export command and the plain file it promises to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeExport {
    pub format: &'static str,
    pub command: SandboxCommand,
    pub archive: PathBuf,
    /// The optional export sidecar containing exact package specs, never secrets.
    pub package_plan: Option<PathBuf>,
}

/// A command that runs inside a sandbox, under its policy. Anyone can make
/// one; only the engine's code that starts programs in a sandbox can take
/// its words out, so an adapter's command cannot be started on the host by
/// mistake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCommand {
    words: Vec<OsString>,
    /// The files enclos staged in the sandbox's `installers/` folder that
    /// the command reads, which a backend whose sandbox does not see that
    /// folder shows it read-only.
    reads: Vec<PathBuf>,
}

/// `word` as a shell reads it back: quoted when it holds anything a shell
/// would read otherwise, such as `${VAR}`, which it would expand, or starts
/// with `=`, which zsh expands to a command's path.
fn shell_word(word: &str) -> String {
    let plain = !word.is_empty()
        && !word.starts_with('=')
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./:=@%+,-".contains(&b));
    match plain {
        true => word.to_owned(),
        false => format!("'{}'", word.replace('\'', "'\\''")),
    }
}

impl SandboxCommand {
    pub fn new(words: Vec<OsString>) -> SandboxCommand {
        SandboxCommand {
            words,
            reads: Vec::new(),
        }
    }

    pub fn from_words(words: &[&str]) -> SandboxCommand {
        SandboxCommand::new(words.iter().map(OsString::from).collect())
    }

    /// The command, reading `staged`, files enclos put in the sandbox's
    /// `installers/` folder.
    pub fn reading(mut self, staged: Vec<PathBuf>) -> SandboxCommand {
        self.reads = staged;
        self
    }

    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// The staged files it reads.
    pub fn reads(&self) -> &[PathBuf] {
        &self.reads
    }

    /// The command as a person would type it.
    pub fn shown(&self) -> String {
        self.words
            .iter()
            .map(|w| shell_word(&w.to_string_lossy()))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The words to start it with: only the engine's code that starts a
    /// program in a sandbox (sessions, and the service runner, whose
    /// commands are the adapter's and read nothing staged).
    pub(crate) fn into_words(self) -> Vec<OsString> {
        self.into_parts().0
    }

    /// Its words and the staged files it reads, for the code that starts it.
    pub(crate) fn into_parts(self) -> (Vec<OsString>, Vec<PathBuf>) {
        (self.words, self.reads)
    }
}

/// A part of a sandbox home that `enclos status` counts on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiskPart {
    /// The runtime's own install: what reinstalling would put back.
    Runtime,
    /// Caches the runtime or its tools rebuild on their own.
    Cache,
}

/// A fact in a file of the sandbox home. The adapter interprets `keys` as
/// native selectors in [`RuntimeAdapter::fact_value`]; the engine only reads
/// the bounded text and makes the result safe to print.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueAt {
    pub file: HomePath,
    pub keys: Vec<String>,
}

/// Where a runtime keeps the facts `enclos status` shows about it. Paths
/// only, inside the sandbox home: the engine does every read, under ADR
/// 0023's rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeFacts {
    /// Its version, when it writes one to a file.
    pub version: Option<ValueAt>,
    /// A file that exists once the runtime is logged in. Only its presence
    /// is read, never its content.
    pub login: Option<HomePath>,
    /// A path that exists while the runtime is installed in the home: gone,
    /// the runtime needs installing again.
    pub install: Option<HomePath>,
}

/// Where a runtime keeps the provider an agent's model calls go to, and
/// the values that mean the agent has none chosen: the runtime then picks
/// one on its own, and may find none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderAt {
    pub at: ValueAt,
    pub unchosen: &'static [&'static str],
    /// What a person runs in the sandbox to choose the agent's provider and
    /// model, for enclos's messages: `enclos connect <sandbox> -- <this>`.
    pub choose: String,
}

/// Where a runtime keeps one agent's data and the facts `status` shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentFacts {
    /// The folder holding the agent's own data.
    pub folder: Option<HomePath>,
    pub model: Option<ValueAt>,
    pub provider: Option<ProviderAt>,
    /// Files that change when the agent is used: the newest gives its last
    /// activity.
    pub activity: Vec<HomePath>,
}

/// How an agent's native delete command uses the runtime's services.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AgentDeleteMode {
    /// Stop installed runtime services while their files are deleted, then
    /// install them again. Hermes's gateway holds every agent's files.
    #[default]
    PauseRuntime,
    /// Keep runtime services running: the native command deletes through
    /// one of them. The command must refuse if its service is unavailable;
    /// agent removal does not start it or substitute an offline delete.
    RuntimeService,
}

/// The agent a runtime always has once installed, such as Hermes's
/// `default`. Made in code, as a constant, so a name that is not a valid
/// agent name does not compile: enclos shows it, and names it in commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BuiltinAgent(&'static str);

impl BuiltinAgent {
    pub const fn new(name: &'static str) -> BuiltinAgent {
        assert!(
            crate::model::sandbox::is_short_name(name),
            "a built-in agent's name is an agent name: a lowercase letter, then 1 to 40 lowercase letters, digits or hyphens"
        );
        BuiltinAgent(name)
    }

    pub const fn as_str(self) -> &'static str {
        self.0
    }

    pub fn agent_name(self) -> AgentName {
        self.0.parse().expect("checked when made")
    }

    pub fn runtime_name(self) -> RuntimeAgentName {
        RuntimeAgentName::from(&self.agent_name())
    }
}

impl fmt::Display for BuiltinAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.0)
    }
}

/// What a fresh install finds, once its installer ran, where the settings
/// it created ([`RuntimeAdapter::fresh_settings`]) set their default
/// ([`RuntimeAdapter::fresh_defaults`]). Whoever changed them since, the
/// installer or a person, enclos reads and says what is there, and never
/// writes it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreshDefaults {
    /// Not set any more.
    Absent,
    /// Still what the fresh settings set.
    Applied,
    /// Set to something else: kept as it is, and the install says so.
    /// Names the setting and what it holds, never a secret.
    Kept(String),
}

/// The settings file a fresh install of a runtime creates in the sandbox
/// home before its installer runs, and only when nothing of the runtime's
/// is there yet ([`RuntimeAdapter::fresh_settings`]): the folder `folder`,
/// made by enclos, holding the file `file`, written by enclos whole, which
/// holds `contents` and nothing else. Creating them shows only that enclos
/// made that file with those bytes then, not who wrote what is there later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshSettings {
    /// One name in the home, such as `.openclaw`: the install creates it,
    /// and an install that finds anything there creates nothing.
    pub folder: &'static str,
    /// The file's name in `folder`.
    pub file: &'static str,
    /// The file's whole contents.
    pub contents: &'static str,
    /// The setting they set, as a person reads it, such as
    /// `browser.extensionRelay.allowLegacyAuth`.
    pub setting: &'static str,
    /// What they set it to, as a person reads it, such as `false`.
    pub value: &'static str,
}

pub trait RuntimeAdapter {
    fn kind(&self) -> RuntimeKind;
    /// The adapter's version, recorded in policy snapshots (ADR 0018).
    fn version(&self) -> &'static str;
    /// The policy layer of destinations the runtime needs to work at all:
    /// `[network] allow_add` and nothing else (design §7).
    fn endpoints(&self) -> &'static str;
    fn installer(&self) -> Installer;
    /// The runtime's own updater, run in the sandbox by `enclos runtime update`,
    /// in order (ADR 0074).
    fn update(&self) -> RuntimeUpdate {
        RuntimeUpdate::default()
    }
    /// What the install puts in the sandbox's home, for a sandbox of
    /// `backend`: a fix for a host tool goes only where that tool needs it.
    fn home_files(&self, backend: BackendKind) -> Vec<HomeFile>;
    /// What a person runs in the sandbox to log the runtime in and set it
    /// up, for enclos's messages: `enclos connect <sandbox> -- <this>`.
    /// enclos shows it, never runs it (ADR 0024).
    fn login(&self) -> String;
    fn create_agent(&self, name: &AgentName) -> SandboxCommand;
    /// The settings a first install creates in the home before its
    /// installer runs, when no runtime is recorded and nothing is at their
    /// folder yet. Never on a reinstall, nor in a home that already has
    /// that folder, whatever it holds. `None` (the default): none.
    fn fresh_settings(&self) -> Option<FreshSettings> {
        None
    }
    /// What `home` holds, once a fresh install's installer ran, where
    /// [`fresh_settings`](Self::fresh_settings) set their default: read with
    /// bounded, link-safe host reads (ADR 0023), to say what is in force,
    /// never to decide who wrote it. [`FreshDefaults::Applied`] (the
    /// default): a runtime with no fresh settings has nothing to say.
    fn fresh_defaults(&self, _home: &Path) -> Result<FreshDefaults, Unreadable> {
        Ok(FreshDefaults::Applied)
    }
    /// The runtime's own commands run in the sandbox right after
    /// [`create_agent`](Self::create_agent) made `name`, such as undoing
    /// what it copied from another agent that is that agent's alone. An
    /// empty list (the default): nothing to run.
    fn after_create_agent(&self, _name: &AgentName) -> Vec<SandboxCommand> {
        Vec::new()
    }
    /// Where the runtime keeps an agent's files, relative to the sandbox
    /// home, for enclos's messages.
    fn agent_files(&self, name: &AgentName) -> String;
    /// What a person runs in the sandbox to talk to an agent, for enclos's
    /// messages: `enclos connect <sandbox> -- <this>` (ADR 0024).
    fn talk(&self, agent: &AgentName) -> String;
    /// The background processes the runtime runs while its sandbox is
    /// started: none, one or several, each with a name of its own. Hermes
    /// has one gateway serving every agent (ADR 0021).
    fn services(&self) -> Vec<RuntimeService>;
    /// The service that listens in the sandbox, whose port the sandbox's
    /// sessions then reach (ADR 0028). `None` (the default): the runtime has
    /// no service its sessions must reach.
    fn listener(&self, _proxy_port: u16) -> Option<RuntimeListener> {
        None
    }
    /// The runtime's dashboard, a page for a browser on the host, served by
    /// a command of its own through `enclos dashboard`: a namespace relay
    /// on Linux (ADR 0040), or an inherited private socket on macOS
    /// (ADR 0063). `None` (the default): the runtime has none.
    fn dashboard(&self) -> Option<RuntimeDashboard> {
        None
    }
    /// Whether the runtime reads `text`, a person's message, as a command
    /// that decides, skips or weakens its approvals. The bridge passes none
    /// on (ADR 0060; asked through [`commands::typed_approval`]). `false`
    /// (the default) is for a runtime with no approval of its own: one that
    /// has any names every such command here.
    fn typed_approval(&self, _text: &str) -> bool {
        false
    }
    /// Whether the runtime's plugin answers `text` itself and gives it to
    /// no agent ([`commands::plugin_answers`]). `false` (the default): it
    /// answers none.
    fn plugin_answers(&self, _text: &str) -> bool {
        false
    }
    /// The service's protected-file consumers. A declared plan is never
    /// replaced by startup-environment delivery, even with no folder
    /// variable. `None`: legacy sandbox-wide startup variables, with no
    /// support for secrets granted to individual agents.
    fn secret_files(&self) -> Option<SecretFiles> {
        None
    }
    /// Files in the home the services read only as they start, for the
    /// built-in agent and `agents` (ADR 0031).
    fn settings_files(&self, agents: &[RuntimeAgentName]) -> Vec<HomePath> {
        self.builtin_agent()
            .map(BuiltinAgent::runtime_name)
            .into_iter()
            .chain(agents.iter().cloned())
            .flat_map(|agent| self.agent_settings_files(&agent))
            .collect()
    }
    /// The settings files of `agent` alone.
    fn agent_settings_files(&self, _agent: &RuntimeAgentName) -> Vec<HomePath> {
        Vec::new()
    }
    /// The part of `text`, the settings file `file`, whose change needs
    /// the services restarted (ADR 0031): a runtime leaves out what it
    /// applies on its own, such as an agent's model it reads again for each
    /// turn (ADR 0069). By default, all of it.
    fn restart_relevant(&self, _file: &HomePath, text: &str) -> String {
        text.to_owned()
    }
    /// Whether `file`, a settings file, changed from `before` to `after` in a
    /// way that may take an access away, such as a person allowed to talk to
    /// an agent: the restart it needs then never waits for running work
    /// (ADR 0097).
    fn settings_may_narrow(&self, _file: &HomePath, _before: &str, _after: &str) -> bool {
        false
    }
    /// Whether `text`, a settings file of an agent, has it read its secrets
    /// from `secrets_file`, as [`RuntimeAdapter::agent_secrets_source`] sets
    /// up (ADR 0036).
    fn reads_agent_secrets(&self, _text: &str, _secrets_file: &Path) -> bool {
        false
    }
    /// The names of the agents the runtime has in this sandbox home, as it
    /// would list them, sorted, read on the host without running anything.
    /// The sandbox writes its home, so implementations never follow a link,
    /// read a bounded number of entries, and answer [`Unreadable`], with
    /// the reason, rather than guess (ADR 0023).
    fn agents_in(&self, home: &Path) -> Result<Vec<RuntimeAgentName>, Unreadable>;
    /// Additional native data whose absence is not established by the roster
    /// and `agent_facts.folder`. The bridge retains an agent's history while
    /// this is true, even when those ordinary observations found nothing.
    fn agent_data_may_remain(
        &self,
        _home: &Path,
        _agent: &RuntimeAgentName,
    ) -> Result<bool, Unreadable> {
        Ok(false)
    }
    /// The native target used when a person omits an agent. Unlike
    /// [`Self::builtin_agent`], this may be an ordinary removable agent
    /// selected by the installed runtime's settings. Read only this home,
    /// with bounded, link-safe reads (ADR 0023); never run native commands.
    /// `None` means no target is selected, not a guessed `default` or `main`.
    fn default_agent(&self, _home: &Path) -> Result<Option<RuntimeAgentName>, Unreadable> {
        Ok(self.builtin_agent().map(BuiltinAgent::runtime_name))
    }
    /// The name of the agent the runtime always has once installed, such as
    /// Hermes's `default`: it exists as long as the runtime, so enclos lists
    /// it without a record and neither adds nor removes it. `None`: every
    /// agent is one enclos adds.
    fn builtin_agent(&self) -> Option<BuiltinAgent> {
        None
    }
    /// The runtime's own command that deletes an agent and its data, run in
    /// the sandbox by `enclos agent rm`. `None`: the runtime has none, so
    /// `agent rm` removes only the record and says the files stay.
    fn delete_agent(&self, _name: &AgentName) -> Option<SandboxCommand> {
        None
    }
    /// Whether native deletion needs the runtime's services stopped or
    /// available. The default preserves runtimes that delete files offline.
    fn agent_delete_mode(&self) -> AgentDeleteMode {
        AgentDeleteMode::PauseRuntime
    }
    /// Whether `runtime configure` stops the runtime's installed services
    /// while its commands run in a sandbox of `backend`, then installs them
    /// again: for a runtime whose running service refuses those commands
    /// from a session there. The default, for a runtime that takes its
    /// settings while it runs, stops nothing.
    fn configure_pauses(&self, _backend: BackendKind) -> bool {
        false
    }
    /// The runtime's own command that finishes a delete of `name` which
    /// [`delete_agent`](Self::delete_agent) left unfinished: run by `agent
    /// rm` when that command failed after the runtime stopped listing the
    /// agent and its folder went, and treated with it as the delete. `None`
    /// (the default): such a failure is a failed delete.
    fn finish_delete_agent(&self, _name: &AgentName) -> Option<SandboxCommand> {
        None
    }
    /// Export one agent with the runtime's own command, inside its sandbox.
    fn export_agent(
        &self,
        _name: &AgentName,
        _prefix: &Path,
        _context: &str,
    ) -> Option<RuntimeExport> {
        None
    }
    /// Restores a complete adapter-owned payload; raw runtime exports keep
    /// using `import_agent`. Context contains only identifier remapping.
    fn import_export(
        &self,
        name: &AgentName,
        archive: &Path,
        format: &str,
        _context: &str,
    ) -> Option<SandboxCommand> {
        (format == "native")
            .then(|| self.import_agent(name, archive))
            .flatten()
    }
    /// The runtime's own command that creates agent `name` from `archive`,
    /// an export made with the runtime's own command (for Hermes, `hermes
    /// profile export`), run in the sandbox by `enclos agent add --from`.
    /// `archive` is a host path beside the sandbox home, which the sandbox
    /// reads and never writes; the runtime extracts it inside
    /// the sandbox, so the host never does. `None`: the runtime cannot
    /// import an agent.
    fn import_agent(&self, _name: &AgentName, _archive: &Path) -> Option<SandboxCommand> {
        None
    }
    /// Home files where native setup may keep this channel's token. Each
    /// identifier is interpreted by `channel_token_is_plain`; the engine
    /// safely reads every file before executing configuration commands.
    fn channel_token_files(
        &self,
        _channel: Channel,
        _agent: &RuntimeAgentName,
    ) -> Vec<(HomePath, &'static str)> {
        Vec::new()
    }
    /// Whether bounded settings text holds a channel token as a literal
    /// value rather than a supported secret reference. `field` is the
    /// identifier from `channel_token_files`, interpreted by the runtime.
    /// An unknown or malformed representation is an error, never a clean
    /// bill of health that would allow overwriting an unexamined token.
    fn channel_token_is_plain(
        &self,
        _channel: Channel,
        _agent: &RuntimeAgentName,
        _text: &str,
        _field: &str,
    ) -> Result<bool, String> {
        Err("this runtime cannot inspect channel tokens".to_owned())
    }
    /// Interpret bounded settings reads with the grants of their owning
    /// agents. Only normalized names/locations return, never secret values.
    fn inspect_settings(
        &self,
        _files: &[settings::SettingsFile],
    ) -> Result<Vec<settings::SettingsFinding>, String> {
        Err("this runtime cannot inspect settings secrets".to_owned())
    }
    /// The runtime's own commands that make `agent` read the secrets the
    /// policy grants it from `secrets_file`, the file `enclos launch` writes
    /// them to while the services run (ADR 0036), run in the sandbox by
    /// `enclos runtime configure`. `None`: the runtime gives no agent
    /// secrets of its own.
    fn agent_secrets_source(
        &self,
        _agent: &RuntimeAgentName,
        _secrets_file: &Path,
    ) -> Option<Vec<SandboxCommand>> {
        None
    }
    /// The runtime's own command that sets `agent`'s setting `key` to
    /// `value`, as written: a secret there is a `${VAR}`, which the runtime
    /// resolves from the agent's secrets, so that enclos hands it a name,
    /// never a value (ADR 0022). `None`: the runtime has no such command.
    fn set_setting(
        &self,
        _agent: &RuntimeAgentName,
        _key: &str,
        _value: &str,
    ) -> Option<SandboxCommand> {
        None
    }
    /// Set one complete secret reference, retaining whether its active
    /// grant belongs to this agent or to the whole sandbox. Native file
    /// references need that distinction; dotenv runtimes use `${VAR}`.
    fn set_secret_setting(
        &self,
        agent: &RuntimeAgentName,
        key: &str,
        variable: &str,
        _target: SecretTarget,
    ) -> Option<SandboxCommand> {
        self.set_setting(agent, key, &format!("${{{variable}}}"))
    }
    /// The settings that set up a bot on `channel`, in order, for
    /// [`set_setting`](Self::set_setting): its token read from the variable
    /// `token` as `${token}`, and the people it answers. The people it
    /// answers come first and the channel is turned on last, so a run that
    /// fails turns no bot on. `None`: the runtime has no such channel.
    fn channel_settings(
        &self,
        _agent: &RuntimeAgentName,
        _channel: Channel,
        _token: &str,
        _answers: &[ChannelUser],
    ) -> Option<Vec<(String, String)>> {
        None
    }

    /// The mobile app's channel for `agent` (ADR 0042): the
    /// plugin the runtime loads, the commands that turn it on once it is in
    /// place, and the settings that tell it its socket, `socket`, a path in
    /// the sandbox home that enclos's bridge connects to, and its `home`
    /// conversation, the runtime's home channel (ADR 0044), and
    /// `bridge_key`, the public key (SEC1, base64url) the bridge signs
    /// runtime-approval decisions with, which the plugin checks each one
    /// against (ADR 0060). The agent's token is a secret the
    /// policy grants it as `MOBILE_APP_TOKEN`. `None`: the runtime has no
    /// such channel.
    /// `token_file` is the core-owned protected per-agent secret file,
    /// passed explicitly so file consumers never infer layout.
    fn app_channel(
        &self,
        _agent: &RuntimeAgentName,
        _socket: &Path,
        _token_file: &Path,
        _home: &str,
        _bridge_key: &str,
    ) -> Option<AppChannel> {
        None
    }

    /// The runtime's own command that reports what each of `agents` used
    /// of its model providers in native chats active since `since` (Unix
    /// seconds), run in the sandbox by `enclos usage`. It reads the
    /// runtime's records inside the sandbox, so the host never opens what
    /// the agent can write, and creates `report`, a new file in the sandbox
    /// home, holding enclos's runtime-neutral usage report
    /// (`engine::usage`, design §11). `None` (the default): the runtime
    /// keeps no usage enclos can read.
    fn usage(
        &self,
        _agents: &[RuntimeAgentName],
        _since: i64,
        _report: &Path,
    ) -> Option<SandboxCommand> {
        None
    }

    // What `enclos status` shows. Each answer may be "cannot
    // tell", and a runtime that names nothing still gets sizes.

    /// Parts of the home counted on their own.
    fn disk_parts(&self) -> Vec<(DiskPart, HomePath)> {
        Vec::new()
    }
    /// Interpret a fact's bounded file contents using this runtime's native
    /// selectors. `Ok(None)` means absent; `Err` means the representation
    /// cannot be interpreted. Error reasons must omit file contents and
    /// secret values. The engine handles path safety and terminal escaping.
    fn fact_value(&self, _at: &ValueAt, _text: &str) -> Result<Option<String>, String> {
        Err("this runtime does not interpret this fact".into())
    }
    fn runtime_facts(&self) -> RuntimeFacts {
        RuntimeFacts::default()
    }
    fn agent_facts(&self, _agent: &RuntimeAgentName) -> AgentFacts {
        AgentFacts::default()
    }

    // What `status` says of the runtime's releases (ADR 0074, proposed).

    /// Read-only fallback for installations that predate version recording.
    fn unrecorded_version(
        &self,
        _home: &Path,
    ) -> Result<Option<crate::model::runtime::RuntimeVersion>, Unreadable> {
        Ok(None)
    }

    /// The installer takes its target from this variable when granted.
    fn version_override(&self) -> Option<&'static str> {
        None
    }

    /// The HTTPS address that names the release the runtime's installer
    /// installs by default, which enclos looks up on the host.
    fn release_source(&self) -> Option<&'static str> {
        None
    }
    /// The version of that release, in the answer from `release_source`:
    /// what the answer says, unchecked; the engine checks it is a version.
    fn release_version(&self, _answer: &str) -> Result<String, String> {
        Err("this runtime names no release enclos reads".into())
    }
    /// The releases enclos's runtime tests passed with before this enclos
    /// release, as the runtime names them.
    fn checked_releases(&self) -> &'static [&'static str] {
        &[]
    }
    /// The runtime's own command that writes its version to `report`, a
    /// file of the sandbox home, for a runtime whose version no home file
    /// holds (`RuntimeFacts::version`). enclos runs it after an install
    /// and records what it reports.
    fn version_command(&self, _report: &Path) -> Option<SandboxCommand> {
        None
    }
    /// The version in what `version_command` wrote, unchecked.
    fn reported_version(&self, _text: &str) -> Result<String, String> {
        Err("this runtime reports no version enclos reads".into())
    }
}

/// What [`RuntimeAdapter::app_channel`] sets up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppChannel {
    /// The plugin's files, by their place in the home.
    pub files: Vec<(HomePath, &'static str)>,
    /// The runtime's own commands, run once the files are in place.
    pub commands: Vec<SandboxCommand>,
    /// Settings for [`RuntimeAdapter::set_setting`], in order, the channel
    /// turned on last.
    pub settings: Vec<(String, String)>,
    /// The oldest release of the runtime the plugin loads in, and how to
    /// tell: `None` when any release does.
    pub requires: Option<RuntimeRequirement>,
}

/// The oldest runtime release an app channel's plugin loads in (#336).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeRequirement {
    /// That release, as the runtime names it.
    pub minimum: &'static str,
    /// A command that exits with [`RuntimeRequirement::TOO_OLD`] when the
    /// installed runtime is older than `minimum`, 0 when it is not, and
    /// otherwise when it cannot tell. `runtime configure` runs it before
    /// anything else, so an older runtime is left as it was.
    pub check: SandboxCommand,
}

impl RuntimeRequirement {
    /// The exit of a check that found the runtime too old.
    pub const TOO_OLD: i32 = 3;
}

/// A name a runtime gives one of its agents, as the runtime writes it.
/// Wider than [`AgentName`] (Hermes allows `_` and a leading digit), but
/// still one printable ASCII word of at most 64 bytes, so it is safe in a
/// message. No `.`: adapters build dot-delimited config keys from the name
/// (OpenClaw's `channels.enclos.accounts.<agent>.enabled`), where a dot
/// reads as a path separator and lands the key in the wrong subtree.
/// Adapters apply their runtime's own rule first; this one is the trait's
/// promise to whoever prints the name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuntimeAgentName(String);

impl RuntimeAgentName {
    /// `[a-z0-9][a-z0-9_-]{0,63}`; `None` otherwise.
    pub fn new(name: &str) -> Option<RuntimeAgentName> {
        let mut chars = name.chars();
        let ok = chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && chars
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
            && name.len() <= 64;
        ok.then(|| RuntimeAgentName(name.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Every agent name is a runtime agent name: the short-name rule is the
/// narrower one.
impl From<&AgentName> for RuntimeAgentName {
    fn from(name: &AgentName) -> RuntimeAgentName {
        RuntimeAgentName(name.as_str().to_owned())
    }
}

impl fmt::Display for RuntimeAgentName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

/// Why an adapter could not read its runtime's agents in a sandbox home
/// (ADR 0023): what the sandbox wrote cannot be read safely, or at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    /// The path, as the sandbox sees it: `~/.hermes/profiles`.
    pub path: String,
    pub why: NotRead,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotRead {
    /// A link, which the sandbox may have pointed anywhere.
    Link,
    NotAFolder,
    Missing,
    /// More entries than an adapter reads.
    TooManyEntries(usize),
    /// Something other than a plain file where a file was expected.
    NotAFile,
    /// A file larger than enclos reads.
    TooLarge(u64),
    /// A file that is not UTF-8 text.
    NotText,
    /// A read failed; the OS's words.
    Io(String),
}

impl fmt::Display for Unreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = &self.path;
        match &self.why {
            NotRead::Link => write!(f, "{path} is a link"),
            NotRead::NotAFolder => write!(f, "{path} is not a folder"),
            NotRead::Missing => write!(f, "{path} is missing"),
            NotRead::TooManyEntries(max) => write!(f, "{path} has more than {max} entries"),
            NotRead::NotAFile => write!(f, "{path} is not a plain file"),
            NotRead::TooLarge(max) => write!(f, "{path} is larger than {max} bytes"),
            NotRead::NotText => write!(f, "{path} is not text"),
            NotRead::Io(e) => write!(f, "{path}: {e}"),
        }
    }
}

/// One background process of a runtime, run by the host's service manager
/// through `enclos launch <sandbox> <name>`.
#[derive(Debug, Clone)]
pub struct RuntimeService {
    pub name: ServiceName,
    pub command: SandboxCommand,
    /// Sent once [`RuntimeAdapter::settings_files`] change (ADR 0031); `TERM`
    /// without a graceful restart, `None` to never restart.
    pub restart: Option<Signal>,
}

/// Which of a service root process's own IPv4 loopback ports may be its
/// listener. This selects candidates, never grants access: the engine still
/// requires one port, exclusive ownership by the recorded process and a
/// port outside enclos's proxy range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerPorts {
    /// A bind on port 0, as Hermes uses. Fixed auxiliary listeners outside
    /// the host's ephemeral range do not become candidates.
    Ephemeral,
    /// The exact IPv4 loopback port configured by the runtime launcher.
    Loopback(u16),
}

/// A runtime service that listens in its sandbox, whose port the runtime's
/// own clients dial (ADR 0028).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeListener {
    /// One of the runtime's [`RuntimeAdapter::services`].
    pub service: ServiceName,
    /// How to select its port from the recorded service process's sockets.
    pub ports: ListenerPorts,
}

/// A runtime's dashboard, served by a command run in its sandbox as a
/// session of its own (ADR 0040).
#[derive(Debug, Clone)]
pub struct RuntimeDashboard {
    /// Serves the dashboard on 127.0.0.1, at a port the kernel picks, in a
    /// server of its own whatever else runs in the sandbox, and runs until
    /// it is stopped: the port is read from the host, never from what the
    /// command says.
    pub command: SandboxCommand,
    /// The path of its page, such as `/`.
    pub page: &'static str,
    /// A server on a host-bound inherited Unix listener, for a backend
    /// that shares the host's network. No TCP fallback is permitted.
    pub socket: Option<RuntimeSocketDashboard>,
    /// The runtime's task board in this dashboard, which the bridge relays
    /// to the browser of the host's person (ADR 0070). `None`: the
    /// runtime has no board the bridge can open.
    pub task_board: Option<&'static task_board::RuntimeTaskBoard>,
}

#[derive(Debug, Clone)]
pub struct RuntimeSocketDashboard {
    /// Trusted adapter source staged read-only for this session.
    pub source: &'static str,
    /// Launches the staged script with the runtime's own dependencies.
    pub launcher: SandboxCommand,
}

/// A runtime's name for one of its services, stable across versions, as it
/// names the service's label and log: the short-name rule, and never
/// `proxy` or `holder`, the sandbox's own services. Made in code, as a
/// constant, so a name that breaks the rule does not compile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServiceName(&'static str);

/// Whether `a` and `b` are the same text, in a `const fn`, which has no
/// string comparison.
const fn same_bytes(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

impl ServiceName {
    pub const fn new(name: &'static str) -> ServiceName {
        assert!(
            crate::model::sandbox::is_short_name(name),
            "a service name is a short name: a lowercase letter, then 1 to 40 lowercase letters, digits or hyphens"
        );
        assert!(
            !same_bytes(name, "proxy"),
            "`proxy` is the sandbox's own service, not a runtime's"
        );
        assert!(
            !same_bytes(name, "holder"),
            "`holder` is the sandbox's own service, its namespace holder (ADR 0039), not a runtime's"
        );
        ServiceName(name)
    }

    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for ServiceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.0)
    }
}

pub fn adapter(kind: RuntimeKind) -> Box<dyn RuntimeAdapter> {
    match kind {
        RuntimeKind::Hermes => Box::new(hermes::Hermes),
        RuntimeKind::OpenClaw => Box::new(openclaw::OpenClaw),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_runtime_names_each_of_its_services_once() {
        for kind in crate::model::runtime::RuntimeKind::ALL {
            let names: Vec<ServiceName> = adapter(kind).services().iter().map(|s| s.name).collect();
            let mut unique = names.clone();
            unique.sort_unstable();
            unique.dedup();
            assert_eq!(unique.len(), names.len(), "{kind}: {names:?}");
        }
    }

    #[test]
    #[should_panic(expected = "short name")]
    fn a_service_name_that_is_not_a_short_name_is_refused() {
        ServiceName::new("Gateway");
    }

    #[test]
    #[should_panic(expected = "sandbox's own service")]
    fn a_service_named_proxy_is_refused() {
        ServiceName::new("proxy");
    }

    #[test]
    #[should_panic(expected = "its namespace holder")]
    fn a_service_named_holder_is_refused() {
        ServiceName::new("holder");
    }

    #[test]
    fn a_name_that_only_starts_like_the_sandboxs_own_is_a_runtimes() {
        assert_eq!(ServiceName::new("holders").as_str(), "holders");
        assert_eq!(ServiceName::new("proxys").as_str(), "proxys");
    }

    #[test]
    fn a_home_file_stays_inside_the_home() {
        let file = |path| HomeFile {
            path,
            contents: "",
            executable: false,
        };
        assert!(file("bin/mktemp").path_is_inside_home());
        for bad in ["", "/etc/x", "../x", "bin/../../x", "bin//x", "./x"] {
            assert!(!file(bad).path_is_inside_home(), "{bad}");
        }
    }

    #[test]
    fn a_runtime_agent_name_is_one_printable_word_and_wider_than_an_agent_name() {
        for good in ["main", "my_bot", "0day", "a-b_c_d", &"x".repeat(64)] {
            assert_eq!(RuntimeAgentName::new(good).unwrap().as_str(), good);
        }
        for bad in [
            "",
            "Main",
            "-x",
            "_x",
            "a b",
            "a/b",
            // No `.`: it reads as a path separator in the dot-delimited
            // config keys adapters build from the name.
            "a.b",
            "a.b-c_d",
            "a\u{1b}[0m",
            "é",
            &"x".repeat(65),
        ] {
            assert!(RuntimeAgentName::new(bad).is_none(), "{bad:?}");
        }
        let main: AgentName = "main".parse().unwrap();
        assert_eq!(RuntimeAgentName::from(&main).as_str(), "main");
    }

    #[test]
    fn unreadable_says_the_path_and_the_reason() {
        let at = |why| Unreadable {
            path: "~/.hermes".to_owned(),
            why,
        };
        assert_eq!(at(NotRead::Link).to_string(), "~/.hermes is a link");
        assert_eq!(
            at(NotRead::TooManyEntries(512)).to_string(),
            "~/.hermes has more than 512 entries"
        );
        assert_eq!(
            at(NotRead::Io("permission denied".into())).to_string(),
            "~/.hermes: permission denied"
        );
    }

    #[test]
    fn a_sandbox_command_is_shown_as_typed() {
        let command = SandboxCommand::from_words(&["hermes", "profile", "create", "main"]);
        assert_eq!(command.shown(), "hermes profile create main");
        assert!(!command.is_empty());
    }
}
