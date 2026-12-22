//! Policy models: what a sandbox may do (design §7, ADRs 0008, 0015, 0018).
//!
//! The filesystem, network, secrets and resources sections so far. `[exec]`
//! arrives with the work that enforces it.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::Timestamp;
use super::audit::Actor;
use super::runtime::RuntimeKind;

/// A policy with every layer applied: what a sandbox actually runs under.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub fs: FsPolicy,
    pub net: NetPolicy,
    /// Secrets every session and service of the sandbox receives, by the
    /// environment variable each is set as (ADR 0022). Left out of the
    /// snapshot when empty, so a policy without any resolves as it did
    /// before secrets existed.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub secrets: SecretGrants,
    /// Secrets granted to one agent each, by its name, then by variable
    /// (ADR 0036): only its runtime's service receives them, through a file
    /// of that agent's. Left out of the snapshot when empty, as `secrets`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub agent_secrets: std::collections::BTreeMap<super::agent::AgentName, SecretGrants>,
    /// Limits on the sandbox's processes, each fixed when it starts (and,
    /// for `memory` and `cpu`, on the sandbox as a whole). Left
    /// out of the snapshot when none is set, as secrets are.
    #[serde(default, skip_serializing_if = "Resources::is_unset")]
    pub resources: Resources,
}

/// Secrets granted, by the environment variable each is set as: to the
/// whole sandbox (ADR 0022), or to one agent (ADR 0036).
pub type SecretGrants = std::collections::BTreeMap<String, super::secret::SecretGrant>;

/// Limits on a sandbox (design §7): `open_files`, `file_size` and
/// `cpu_seconds` on each of its processes, `memory` and `cpu` on the
/// sandbox as a whole, its sessions and services together. The Seatbelt backend
/// enforces `open_files`, through the process limits macOS keeps, and
/// refuses the others (ADR 0033), so a policy it stores holds none of them;
/// bubblewrap enforces `open_files`, `memory` and `cpu`. `memory` and `cpu`
/// are kept as written for Seatbelt's refusal, and read by
/// [`super::limits`] for bubblewrap.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resources {
    /// The most file descriptors (files, sockets, pipes) a process holds at
    /// once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_files: Option<u64>,
    /// The largest file a process writes, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_size: Option<ByteSize>,
    /// The most CPU time a process uses, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_seconds: Option<u64>,
    /// A memory limit, as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    /// A share of CPU cores, as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<String>,
}

impl Resources {
    pub fn is_unset(&self) -> bool {
        *self == Resources::default()
    }

    /// Whether `to` limits nothing more than this does.
    fn widens(&self, to: &Resources) -> bool {
        fn raised<T: PartialOrd>(from: Option<T>, to: Option<T>) -> bool {
            match (from, to) {
                (_, None) => true,
                (None, Some(_)) => false,
                (Some(from), Some(to)) => to >= from,
            }
        }
        use super::limits::{CpuShare, memory};
        raised(self.open_files, to.open_files)
            && raised(self.file_size, to.file_size)
            && raised(self.cpu_seconds, to.cpu_seconds)
            && (self.memory == to.memory
                || match (&self.memory, &to.memory) {
                    (_, None) => true,
                    (Some(from), Some(to)) => {
                        matches!((memory(from), memory(to)), (Ok(from), Ok(to)) if to >= from)
                    }
                    (None, Some(_)) => false,
                })
            && (self.cpu == to.cpu
                || match (&self.cpu, &to.cpu) {
                    (_, None) => true,
                    (Some(from), Some(to)) => matches!(
                        (from.parse::<CpuShare>(), to.parse::<CpuShare>()),
                        (Ok(from), Ok(to)) if to >= from
                    ),
                    (None, Some(_)) => false,
                })
    }
}

/// A size in bytes, written `1048576` (a number or text), `512K`, `100M`
/// or `2G` (powers of 1024).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "SizeText", into = "String")]
pub struct ByteSize(pub u64);

/// How a size is written: a number of bytes, or text.
#[derive(Deserialize)]
#[serde(
    untagged,
    expecting = "a size: a whole number of bytes, or one ending in K, M or G, such as \"512M\""
)]
enum SizeText {
    Bytes(u64),
    Text(String),
}

impl TryFrom<SizeText> for ByteSize {
    type Error = InvalidByteSize;

    fn try_from(size: SizeText) -> Result<Self, Self::Error> {
        match size {
            SizeText::Bytes(bytes) => Ok(ByteSize(bytes)),
            SizeText::Text(text) => text.parse(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a size: write a number of bytes, or one ending in K, M or G, such as `512M`")]
pub struct InvalidByteSize(pub String);

impl FromStr for ByteSize {
    type Err = InvalidByteSize;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = || InvalidByteSize(s.to_owned());
        let (number, unit) = match s.char_indices().last() {
            Some((at, unit @ ('K' | 'M' | 'G'))) => (&s[..at], unit),
            _ => (s, 'B'),
        };
        let shift = match unit {
            'K' => 10,
            'M' => 20,
            'G' => 30,
            _ => 0,
        };
        if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        let n: u64 = number.parse().map_err(|_| invalid())?;
        n.checked_mul(1 << shift).map(ByteSize).ok_or_else(invalid)
    }
}

impl TryFrom<String> for ByteSize {
    type Error = InvalidByteSize;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<ByteSize> for String {
    fn from(size: ByteSize) -> String {
        size.to_string()
    }
}

impl fmt::Display for ByteSize {
    /// The largest unit that writes it whole.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.0;
        let text = match bytes {
            0 => "0".to_owned(),
            b if b.is_multiple_of(1 << 30) => format!("{}G", b >> 30),
            b if b.is_multiple_of(1 << 20) => format!("{}M", b >> 20),
            b if b.is_multiple_of(1 << 10) => format!("{}K", b >> 10),
            b => b.to_string(),
        };
        f.pad(&text)
    }
}

/// Paths as written in policy files: absolute, `~/…`, or starting with the
/// `{home}` (the sandbox's home) or `{tmp}` placeholders.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsPolicy {
    /// Where the sandbox may write.
    pub write: Vec<String>,
    /// What the sandbox may not read; everything else is readable (ADR 0015).
    pub read_deny: Vec<String>,
    /// What the sandbox may read but not change, although a write grant
    /// covers it, such as a shell's startup file (ADR 0058). Left out of the
    /// snapshot when empty, so a policy without any keeps its snapshot's
    /// hash.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_only: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetPolicy {
    /// Which destinations are reachable at all (ADR 0025).
    pub mode: NetMode,
    /// Destinations the proxy lets through: `host`, `host:port` or
    /// `*.domain`. Without a port, 443.
    pub allow: Vec<String>,
    /// Allowed hosts that may resolve to private addresses (ADR 0017).
    pub private: Vec<String>,
    pub log: NetLog,
    /// Whether the sandbox may bind and accept TCP on any port but enclos's
    /// proxy range (ADR 0028), for a runtime whose service listens, such as
    /// Hermes's gateway. Who reaches a listener depends on the backend
    /// (`BackendKind::listening`): on Seatbelt nothing holds it to
    /// loopback, so it can serve the network; on bubblewrap it is in the
    /// sandbox's own network namespace, which the host's network does not
    /// reach (ADR 0040).
    #[serde(default)]
    pub listen: bool,
    /// Which ports `public` mode opens to any public address (ADR 0058);
    /// read through [`NetPolicy::public_reach`]. Left out of the snapshot at
    /// its default, the web ports, so a policy that does not set it keeps
    /// its snapshot's hash.
    #[serde(default, skip_serializing_if = "PublicPorts::is_web")]
    pub public_ports: PublicPorts,
}

impl NetPolicy {
    /// The ports this policy opens to any public address: those of
    /// `public_ports` in `public` mode, none in `allowlist` mode, whatever
    /// `public_ports` says. The one place the two are read together.
    pub fn public_reach(&self) -> Option<PublicPorts> {
        (self.mode == NetMode::Public).then_some(self.public_ports)
    }
}

/// The ports `public` mode opens to any public address (ADR 0058).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicPorts {
    /// The web ports, 80 and 443 (ADR 0025).
    #[default]
    Web,
    /// Every port.
    Any,
}

impl PublicPorts {
    pub fn is_web(&self) -> bool {
        *self == PublicPorts::Web
    }

    pub fn as_str(self) -> &'static str {
        match self {
            PublicPorts::Web => "web",
            PublicPorts::Any => "any",
        }
    }

    /// Where `public` mode reaches, as messages say it.
    pub fn described(self) -> &'static str {
        match self {
            PublicPorts::Web => "on ports 80 and 443",
            PublicPorts::Any => "on any port",
        }
    }

    /// Whether these ports hold `port`; [`NetPolicy::public_reach`] says
    /// whether the policy opens them at all.
    pub fn open(self, port: u16) -> bool {
        match self {
            PublicPorts::Web => NetMode::PUBLIC_PORTS.contains(&port),
            PublicPorts::Any => true,
        }
    }
}

impl fmt::Display for PublicPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// Which destinations a sandbox may reach (ADR 0025). Either way, every
/// connection goes through the proxy, is logged, and reaches only addresses
/// it validated (ADR 0017).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetMode {
    /// Only the destinations listed in `allow`.
    #[default]
    Allowlist,
    /// Any public address on the ports `public_ports` names, by default
    /// the web ports, 80 and 443, as well as what `allow` lists.
    Public,
}

impl NetMode {
    /// The ports public mode opens to any public address, unless the policy
    /// opens every port ([`PublicPorts::Any`]).
    pub const PUBLIC_PORTS: [u16; 2] = [80, 443];

    pub fn as_str(self) -> &'static str {
        match self {
            NetMode::Allowlist => "allowlist",
            NetMode::Public => "public",
        }
    }
}

impl fmt::Display for NetMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// What the network log keeps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetLog {
    /// Host, port, address, verdict, bytes and duration; never contents.
    #[default]
    Metadata,
}

/// The name of a template: same rule as a sandbox name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TemplateName(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "`{0}` is not a template name: use lowercase letters, digits and hyphens, such as `assistant`"
)]
pub struct InvalidTemplateName(pub String);

impl TemplateName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for TemplateName {
    type Err = InvalidTemplateName;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut chars = s.chars();
        let first_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase());
        let rest_ok = chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if first_ok && rest_ok && (2..=41).contains(&s.len()) {
            Ok(TemplateName(s.to_owned()))
        } else {
            Err(InvalidTemplateName(s.to_owned()))
        }
    }
}

impl TryFrom<String> for TemplateName {
    type Error = InvalidTemplateName;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<TemplateName> for String {
    fn from(name: TemplateName) -> String {
        name.0
    }
}

impl fmt::Display for TemplateName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

/// The SHA-256 of a resolved policy and its inputs, in hex.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SnapshotId(pub String);

impl SnapshotId {
    /// The first 12 hex digits, enough to tell snapshots apart in output.
    pub fn short(&self) -> &str {
        &self.0[..self.0.len().min(12)]
    }
}

impl fmt::Display for SnapshotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

/// What a snapshot was resolved from, so it can be told apart from the same
/// overrides resolved against another template or enclos version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyInputs {
    pub enclos_version: String,
    /// SHA-256 of the built-in defaults.
    pub defaults: String,
    pub template: TemplateName,
    /// SHA-256 of the template's content.
    pub template_hash: String,
    /// The runtime adapter's contributed endpoints, once a runtime is installed.
    pub adapter: Option<AdapterInput>,
    /// SHA-256 of the sandbox's `policy.toml`.
    pub overrides: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterInput {
    pub runtime: String,
    pub version: String,
    pub hash: String,
}

/// An immutable, fully resolved policy (ADR 0018).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySnapshot {
    pub id: SnapshotId,
    pub inputs: PolicyInputs,
    pub policy: Policy,
    /// The sandbox's `policy.toml` it was resolved from, whose SHA-256
    /// `inputs.overrides` holds, as `new` checks: what `policy discard`
    /// writes back.
    overrides: String,
}

impl PolicySnapshot {
    /// A snapshot of `policy`, resolved from `overrides`: none when the text
    /// is not the one `inputs` names.
    pub fn new(
        id: SnapshotId,
        inputs: PolicyInputs,
        policy: Policy,
        overrides: String,
    ) -> Option<Self> {
        (crate::policy::sha256_hex(overrides.as_bytes()) == inputs.overrides).then_some(Self {
            id,
            inputs,
            policy,
            overrides,
        })
    }

    /// The `policy.toml` this snapshot was resolved from.
    pub fn overrides_text(&self) -> &str {
        &self.overrides
    }

    /// The runtime whose layer this snapshot was resolved with, when the
    /// sandbox does not have that runtime `recorded`: destinations only a
    /// recorded runtime brings, which nothing grants without it (design §7).
    /// None when it names no layer, or the recorded runtime's.
    pub fn layer_without_its_runtime(&self, recorded: Option<RuntimeKind>) -> Option<&str> {
        let layer = self.inputs.adapter.as_ref()?;
        match recorded {
            Some(kind) if kind.as_str() == layer.runtime => None,
            _ => Some(&layer.runtime),
        }
    }
}

impl Policy {
    /// Whether `self` and `other` have the same rules a session keeps from
    /// its start: files and listening, which its compiled policy holds, the
    /// secrets it is given and the limits it starts under (design §7). The
    /// rest is the proxy's, which applies it live.
    pub fn same_at_launch(&self, other: &Policy) -> bool {
        self.fs == other.fs
            && self.net.listen == other.net.listen
            && self.secrets == other.secrets
            && self.agent_secrets == other.agent_secrets
            && self.resources == other.resources
    }

    /// Whether going from this policy to `to` takes nothing away of what a
    /// running session keeps from its start ([`Policy::same_at_launch`]).
    /// What this cannot tell to be wider is taken for narrower.
    pub fn widens_at_launch(&self, to: &Policy) -> bool {
        let secrets = |from: &SecretGrants, to: &SecretGrants| {
            from.iter().all(|(name, grant)| to.get(name) == Some(grant))
        };
        within(&self.fs.write, &to.fs.write)
            && within(&to.fs.read_deny, &self.fs.read_deny)
            && within(&to.fs.read_only, &self.fs.read_only)
            && (to.net.listen || !self.net.listen)
            && secrets(&self.secrets, &to.secrets)
            && self.agent_secrets.iter().all(|(agent, grants)| {
                to.agent_secrets
                    .get(agent)
                    .is_some_and(|now| secrets(grants, now))
            })
            && self.resources.widens(&to.resources)
    }

    /// [`Policy::widens_at_launch`], and no network access taken away.
    pub fn only_widens(&self, to: &Policy) -> bool {
        self.widens_at_launch(to)
            && within(&self.net.allow, &to.net.allow)
            && within(&self.net.private, &to.net.private)
            && (self.net.mode == to.net.mode || to.net.mode == NetMode::Public)
            && self.net.public_ports == to.net.public_ports
            && self.net.log == to.net.log
    }
}

fn within(some: &[String], all: &[String]) -> bool {
    some.iter().all(|entry| all.contains(entry))
}

/// A sandbox's pending policy: a snapshot saved because the user declined
/// the restart it needs. It applies to nothing until `policy apply`
/// (design §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPolicy {
    pub snapshot: SnapshotId,
    pub by: Actor,
    pub at: Timestamp,
    /// The version it restores, when it is a rollback.
    pub restores: Option<u32>,
}

/// One entry of a sandbox's append-only policy history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyVersion {
    pub version: u32,
    pub snapshot: SnapshotId,
    pub by: Actor,
    pub at: Timestamp,
    /// The version a rollback restored.
    pub restores: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_read_back_as_they_were_written() {
        for bytes in [0, 1, 1023, 1024, 1536, 1 << 20, 3 << 30, u64::MAX] {
            let size = ByteSize(bytes);
            assert_eq!(size.to_string().parse::<ByteSize>(), Ok(size), "{bytes}");
        }
        assert_eq!("512K".parse::<ByteSize>(), Ok(ByteSize(512 << 10)));
        for bad in [
            "",
            "K",
            "1m",
            "1.5G",
            " 1G",
            "1KB",
            "-1",
            "17179869184G",
            "18446744073709551616",
        ] {
            assert!(bad.parse::<ByteSize>().is_err(), "{bad:?}");
        }
    }

    /// A runtime layer counts only with that runtime recorded: with none, or
    /// another, the snapshot holds destinations nothing grants.
    #[test]
    fn a_runtime_layer_is_its_runtimes_alone() {
        let overrides = String::new();
        let inputs = |adapter: Option<&str>| PolicyInputs {
            enclos_version: "0.1.0".into(),
            defaults: "d".into(),
            template: "assistant".parse().unwrap(),
            template_hash: "t".into(),
            adapter: adapter.map(|runtime| AdapterInput {
                runtime: runtime.into(),
                version: "1".into(),
                hash: "h".into(),
            }),
            overrides: crate::policy::sha256_hex(overrides.as_bytes()),
        };
        let snapshot = |adapter| {
            PolicySnapshot::new(
                SnapshotId("s".into()),
                inputs(adapter),
                Policy::default(),
                overrides.clone(),
            )
            .unwrap()
        };
        let none = snapshot(None);
        assert_eq!(none.layer_without_its_runtime(None), None);
        assert_eq!(
            none.layer_without_its_runtime(Some(RuntimeKind::Hermes)),
            None
        );
        let openclaw = snapshot(Some("openclaw"));
        assert_eq!(openclaw.layer_without_its_runtime(None), Some("openclaw"));
        assert_eq!(
            openclaw.layer_without_its_runtime(Some(RuntimeKind::Hermes)),
            Some("openclaw")
        );
        assert_eq!(
            openclaw.layer_without_its_runtime(Some(RuntimeKind::OpenClaw)),
            None
        );
        // A layer naming no runtime this enclos knows is nobody's.
        let unknown = snapshot(Some("other"));
        assert_eq!(
            unknown.layer_without_its_runtime(Some(RuntimeKind::OpenClaw)),
            Some("other")
        );
    }

    #[test]
    fn the_rules_a_session_keeps_from_its_start_are_its_files_listening_secrets_and_limits() {
        let old = Policy::default();
        let mut limits = old.clone();
        limits.resources.cpu_seconds = Some(60);
        assert!(!old.same_at_launch(&limits));
        let mut net = old.clone();
        net.net.allow.push("a.example.com".into());
        net.net.mode = NetMode::Public;
        assert!(old.same_at_launch(&net));
        let mut writes = old.clone();
        writes.fs.write.push("~/work".into());
        assert!(!old.same_at_launch(&writes));
        let mut listens = old.clone();
        listens.net.listen = true;
        assert!(!old.same_at_launch(&listens));
        // What a session or an agent's service is given, from its start.
        let grant: crate::model::secret::SecretGrant = "secret:home/xy".parse().unwrap();
        let mut secrets = old.clone();
        secrets.secrets.insert("T".into(), grant.clone());
        assert!(!old.same_at_launch(&secrets));
        let mut agents = old.clone();
        agents
            .agent_secrets
            .entry("main".parse().unwrap())
            .or_default()
            .insert("T".into(), grant);
        assert!(!old.same_at_launch(&agents));
    }

    #[test]
    fn a_policy_only_widens_when_it_takes_nothing_away() {
        let mut old = Policy::default();
        old.fs.write = vec!["/a".into()];
        old.fs.read_deny = vec!["/key".into(), "/other".into()];
        old.net.allow = vec!["a.example.com".into()];
        old.resources.memory = Some("2G".into());
        let grant: crate::model::secret::SecretGrant = "secret:home/xy".parse().unwrap();
        old.secrets.insert("T".into(), grant.clone());
        let changed = |f: &dyn Fn(&mut Policy)| {
            let mut to = old.clone();
            f(&mut to);
            to
        };
        let wider: [&dyn Fn(&mut Policy); 9] = [
            &|_| {},
            &|p| p.fs.write.push("/b".into()),
            &|p| drop(p.fs.read_deny.pop()),
            &|p| p.net.listen = true,
            &|p| p.resources.memory = Some("3072M".into()),
            &|p| p.resources.memory = None,
            &|p| p.net.mode = NetMode::Public,
            &|p| p.net.allow.push("b.example.com".into()),
            &|p| drop(p.secrets.insert("U".into(), grant.clone())),
        ];
        for (i, f) in wider.iter().enumerate() {
            assert!(old.only_widens(&changed(f)), "{i}");
        }
        let narrower: [&dyn Fn(&mut Policy); 10] = [
            &|p| p.fs.write.clear(),
            // Mixed: one path for another.
            &|p| p.fs.write = vec!["/b".into()],
            &|p| p.fs.read_deny.push("/more".into()),
            &|p| p.fs.read_only.push("/a/rc".into()),
            &|p| p.net.allow.clear(),
            &|p| p.resources.memory = Some("1G".into()),
            &|p| p.resources.cpu_seconds = Some(60),
            &|p| p.resources.cpu = Some("1".into()),
            &|p| p.secrets.clear(),
            &|p| p.resources.memory = Some("unreadable".into()),
        ];
        for (i, f) in narrower.iter().enumerate() {
            assert!(!old.only_widens(&changed(f)), "{i}");
        }
        assert!(!changed(&|p| p.net.listen = true).only_widens(&old));
        assert!(!changed(&|p| p.net.mode = NetMode::Public).only_widens(&old));
    }

    #[test]
    fn template_names_follow_the_naming_rule() {
        assert!("assistant".parse::<TemplateName>().is_ok());
        assert!("mcp-only".parse::<TemplateName>().is_ok());
        let name: TemplateName = "assistant".parse().unwrap();
        assert_eq!(format!("{name:<12}|"), "assistant   |");
        for bad in ["", "A", "1x", "a b", "../x"] {
            assert!(bad.parse::<TemplateName>().is_err(), "{bad}");
        }
    }

    #[test]
    fn snapshot_ids_shorten_for_display() {
        let id = SnapshotId("0123456789abcdef".into());
        assert_eq!(id.short(), "0123456789ab");
    }
}
