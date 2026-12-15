//! How devices reach the bridge, which listens on the host's loopback only
//! (ADR 0042). The transport puts the bridge on a network the
//! person's devices are on, and says who each caller is. Tailscale is the
//! only one for now: `tailscale serve` forwards to the loopback and adds the
//! caller's tailnet login and address, and `tailscale whois` names the
//! caller's node.

use std::fmt;
use std::path::Path;
use std::str::FromStr;

/// The transports enclos knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tailscale,
}

/// Where the Mac app keeps its command.
const TAILSCALE_MAC_APP: &str = "/Applications/Tailscale.app/Contents/MacOS/Tailscale";

/// Where a `tailscale` command is looked for, and nowhere else: the bridge
/// runs it outside every sandbox and believes what it says about a caller,
/// so it is never taken from the PATH, where a folder a sandbox writes may
/// come first.
const TAILSCALE_PLACES: [&str; 6] = [
    "/usr/bin/tailscale",
    "/usr/sbin/tailscale",
    "/usr/local/bin/tailscale",
    "/snap/bin/tailscale",
    "/opt/homebrew/bin/tailscale",
    TAILSCALE_MAC_APP,
];

/// How long one `tailscale` command may take. `whois` and `serve status`
/// ask the local daemon and answer in a fraction of a second, so this is
/// reached only by one that hangs, which would otherwise hold a caller's
/// place among those not yet authenticated.
const TAILSCALE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

impl Transport {
    pub const ALL: [Transport; 1] = [Transport::Tailscale];

    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Tailscale => "tailscale",
        }
    }

    /// The header the transport adds with the caller's login, which the
    /// bridge takes as the person speaking.
    pub fn login_header(self) -> &'static str {
        match self {
            Transport::Tailscale => "Tailscale-User-Login",
        }
    }

    /// The header the transport adds with the caller's address on the
    /// network, which [`Transport::whois`] takes.
    pub fn address_header(self) -> &'static str {
        match self {
            // `tailscale serve` proxies over HTTP, and says who it proxies for
            Transport::Tailscale => "X-Forwarded-For",
        }
    }

    /// Who is at `address` on the network, as the transport knows them: the
    /// person and the node.
    pub fn whois(self, address: &str) -> Result<Caller, String> {
        match self {
            Transport::Tailscale => tailscale_whois(address),
        }
    }

    /// Why a connection without that header is refused.
    pub fn no_login(self) -> &'static str {
        match self {
            Transport::Tailscale => {
                "no Tailscale login: reach the bridge through `tailscale serve`"
            }
        }
    }

    /// The command that puts the bridge's loopback port on the network.
    pub fn expose_hint(self, port: u16) -> String {
        match self {
            Transport::Tailscale => format!("tailscale serve --bg {port}"),
        }
    }

    /// Who the transport lets reach the bridge's loopback `port`, as its
    /// own settings say now.
    pub fn exposure(self, port: u16) -> Exposure {
        match self {
            Transport::Tailscale => match tailscale(&["serve", "status", "--json"]) {
                Ok(settings) => serve_exposure(&settings, port),
                Err(why) => Exposure::Unknown(why),
            },
        }
    }

    /// The bridge's address on the network, for the pairing link; `None`
    /// when it cannot be read, so the user gives it.
    pub fn address(self) -> Option<String> {
        match self {
            Transport::Tailscale => tailscale_address(),
        }
    }

    /// What the address looks like, for the message asking for it.
    pub fn address_form(self) -> &'static str {
        match self {
            Transport::Tailscale => "https://<host>.<tailnet>.ts.net",
        }
    }
}

/// Who the transport lets reach the bridge's port (ADR 0083).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exposure {
    /// The network's own nodes, through the transport's proxy, which says
    /// who each caller is.
    Network,
    /// Nothing forwards to the port: no device reaches the bridge.
    NotServed,
    /// Anyone on the internet, at this address.
    Internet(String),
    /// The network's nodes, but as plain TCP at this port: nothing says who
    /// a caller is, and the headers the bridge reads are the caller's own.
    Unnamed(String),
    /// The transport's settings could not be read, and why.
    Unknown(String),
}

impl Exposure {
    /// Why the bridge takes no caller under this exposure, if it does not.
    pub fn closes(&self) -> Option<String> {
        match self {
            Exposure::Internet(at) => Some(format!(
                "`tailscale funnel` opens the bridge's port to the internet at {at}. Turn that funnel off (`tailscale funnel status` shows it) and keep `tailscale serve`"
            )),
            Exposure::Unnamed(at) => Some(format!(
                "`tailscale serve` forwards plain TCP on port {at} to the bridge's port, which names no caller. Remove that forward (`tailscale serve status` shows it) and serve the port over HTTPS"
            )),
            Exposure::Network | Exposure::NotServed | Exposure::Unknown(_) => None,
        }
    }
}

/// What `tailscale serve status --json` says of the loopback `port`. Its
/// answer is the serve settings: `Web` holds the HTTPS handlers by
/// `host:port`, `TCP` the plain forwards by port, `AllowFunnel` the
/// `host:port`s open to the internet. Settings of a `serve` or `funnel`
/// running in a terminal are under `Foreground`, and those of a service
/// under `Services`, each of the same shape.
fn serve_exposure(settings: &[u8], port: u16) -> Exposure {
    let Ok(root) = serde_json::from_slice::<serde_json::Value>(settings) else {
        return Exposure::Unknown("cannot read `tailscale serve status`'s answer".to_owned());
    };
    let nested = |key: &str| {
        root.get(key)
            .and_then(|v| v.as_object())
            .into_iter()
            .flat_map(|map| map.values())
    };
    let mut found = Exposure::NotServed;
    for config in std::iter::once(&root)
        .chain(nested("Foreground"))
        .chain(nested("Services"))
    {
        let forwards = config.get("TCP").and_then(|v| v.as_object());
        for (at, forward) in forwards.into_iter().flatten() {
            let target = forward.get("TCPForward").and_then(|v| v.as_str());
            if target.is_some_and(|target| points_at(target, port)) {
                found = worse(found, Exposure::Unnamed(at.clone()));
            }
        }
        let handlers = config.get("Web").and_then(|v| v.as_object());
        for (at, web) in handlers.into_iter().flatten() {
            let ours = web
                .get("Handlers")
                .and_then(|v| v.as_object())
                .into_iter()
                .flat_map(|handlers| handlers.values())
                .filter_map(|handler| handler.get("Proxy")?.as_str())
                .any(|target| points_at(target, port));
            if !ours {
                continue;
            }
            let funnelled = config
                .get("AllowFunnel")
                .and_then(|v| v.get(at))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            found = worse(
                found,
                match funnelled {
                    true => Exposure::Internet(at.clone()),
                    false => Exposure::Network,
                },
            );
        }
    }
    found
}

/// The one of the two that lets more callers in.
fn worse(a: Exposure, b: Exposure) -> Exposure {
    let rank = |e: &Exposure| match e {
        Exposure::Internet(_) => 3,
        Exposure::Unnamed(_) => 2,
        Exposure::Network => 1,
        Exposure::NotServed | Exposure::Unknown(_) => 0,
    };
    if rank(&b) > rank(&a) { b } else { a }
}

/// Whether a serve target (`http://127.0.0.1:47100`, `127.0.0.1:47100`,
/// `https+insecure://localhost:47100/path`) is the host's loopback `port`.
fn points_at(target: &str, port: u16) -> bool {
    let rest = target.split_once("://").map_or(target, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    ["127.0.0.1", "localhost", "[::1]"]
        .iter()
        .any(|host| authority.eq_ignore_ascii_case(&format!("{host}:{port}")))
}

/// Who calls the bridge, as the transport knows them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The person's login.
    pub login: String,
    /// The node's id, which stays the same when the node is renamed.
    pub node_id: String,
    /// The node's name, for people to read.
    pub node: String,
}

/// The caller's address in the transport's address header: the last one,
/// which the transport's proxy adds after any the caller sent itself.
pub fn caller_address(header: &str) -> Option<String> {
    let last = header.rsplit(',').next()?.trim();
    // An address, not anything else a command could take for an option
    let ip = last
        .parse::<std::net::IpAddr>()
        .or_else(|_| last.parse::<std::net::SocketAddr>().map(|a| a.ip()))
        .ok()?;
    Some(ip.to_string())
}

/// The `tailscale` commands this host may run, from [`TAILSCALE_PLACES`].
/// A sandbox that writes where the user does (the `autonomous` template)
/// could replace a copy the user can change, so where a copy only root can
/// change exists, no other is ever run: not first, and not when that one
/// fails.
fn tailscale_commands() -> Vec<&'static Path> {
    chosen(
        TAILSCALE_PLACES.iter().map(Path::new).collect(),
        only_root_changes,
    )
}

/// Of `places`, in their order: those that exist and `trusted` holds for,
/// or, where it holds for none, those that exist.
fn chosen(places: Vec<&Path>, trusted: impl Fn(&Path) -> bool) -> Vec<&Path> {
    let found: Vec<&Path> = places.into_iter().filter(|p| p.is_file()).collect();
    let kept: Vec<&Path> = found.iter().copied().filter(|p| trusted(p)).collect();
    if kept.is_empty() { found } else { kept }
}

/// How many links one path may lead through, as the system itself allows.
const LINKS: usize = 40;

/// Whether only root can change what runs at `path`: every folder, every
/// link and the file met on the way from the root are root's, and no group
/// or other user writes the folders or the file. A link is followed one
/// step at a time, so a link in a folder someone else writes is seen, which
/// resolving the whole path first would hide.
fn only_root_changes(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    use std::path::{Component, PathBuf};
    if !path.is_absolute() {
        return false;
    }
    let roots = |at: &Path| {
        std::fs::symlink_metadata(at).ok().filter(|meta| {
            meta.uid() == 0 && (meta.file_type().is_symlink() || meta.mode() & 0o022 == 0)
        })
    };
    let mut left: Vec<std::ffi::OsString> = path
        .components()
        .rev()
        .map(|part| part.as_os_str().to_owned())
        .collect();
    let mut at = PathBuf::new();
    let mut links = 0;
    while let Some(part) = left.pop() {
        match Path::new(&part).components().next() {
            Some(Component::RootDir) => at = PathBuf::from("/"),
            Some(Component::CurDir) | None => continue,
            Some(Component::ParentDir) => {
                at.pop();
                continue;
            }
            Some(_) => at.push(&part),
        }
        let Some(meta) = roots(&at) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            links += 1;
            let Ok(target) = std::fs::read_link(&at) else {
                return false;
            };
            if links > LINKS {
                return false;
            }
            at.pop();
            left.extend(
                target
                    .components()
                    .rev()
                    .map(|part| part.as_os_str().to_owned()),
            );
        }
    }
    at.is_file()
}

/// `command <args>`. The Mac app's program is both the app and the command,
/// and tells which is meant from variables a terminal sets (`TERM`, `SHLVL`),
/// which a service has none of: without this one, which Tailscale documents
/// for scripts, it fails to open the app instead of answering.
fn tailscale_command(command: &Path, args: &[&str]) -> std::process::Command {
    let mut command = std::process::Command::new(command);
    command.args(args).env("TAILSCALE_BE_CLI", "1");
    command
}

/// `tailscale <args>`, from the first of [`tailscale_commands`] that
/// answers with success; else why none did.
fn tailscale(args: &[&str]) -> Result<Vec<u8>, String> {
    let mut why = format!("no `tailscale` command at {}", TAILSCALE_PLACES.join(", "));
    for command in tailscale_commands() {
        let asked = format!("`{} {}`", command.display(), args.join(" "));
        match crate::lifecycle::bounded::output_within(
            &mut tailscale_command(command, args),
            TAILSCALE_WAIT,
        ) {
            Ok(out) if out.status.success() => return Ok(out.stdout),
            Ok(out) => {
                why = format!(
                    "{asked} failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            Err(e) => why = format!("cannot run {asked}: {e}"),
        }
    }
    Err(why)
}

/// `tailscale whois --json <address>`.
fn tailscale_whois(address: &str) -> Result<Caller, String> {
    let answer = tailscale(&["whois", "--json", address])?;
    whois_caller(&answer).ok_or_else(|| "cannot read `tailscale whois`'s answer".to_owned())
}

/// The caller in `tailscale whois --json`'s output: `UserProfile.LoginName`,
/// `Node.StableID` and the node's name.
fn whois_caller(answer: &[u8]) -> Option<Caller> {
    let answer: serde_json::Value = serde_json::from_slice(answer).ok()?;
    let node = answer.get("Node")?;
    let text = |value: Option<&serde_json::Value>| {
        value
            .and_then(|v| v.as_str())
            .map(|v| v.trim_end_matches('.').to_owned())
            .filter(|v| !v.is_empty())
    };
    Some(Caller {
        login: text(answer.get("UserProfile")?.get("LoginName"))?,
        node_id: text(node.get("StableID"))?,
        // The node's owner names it: shown at the terminal, so made plain
        node: super::text::plain(
            &text(node.get("ComputedName")).or_else(|| text(node.get("Name")))?,
            64,
            "unnamed node",
        ),
    })
}

/// `https://<host>.<tailnet>.ts.net`, from `tailscale status --json`.
fn tailscale_address() -> Option<String> {
    dns_name_url(&tailscale_status()?)
}

/// `tailscale status --json`.
fn tailscale_status() -> Option<Vec<u8>> {
    tailscale(&["status", "--json"])
        .ok()
        .filter(|out| !out.is_empty())
}

/// The address in `tailscale status --json`'s output, from `Self.DNSName`.
fn dns_name_url(status: &[u8]) -> Option<String> {
    let status: serde_json::Value = serde_json::from_slice(status).ok()?;
    let name = status.get("Self")?.get("DNSName")?.as_str()?;
    let name = name.trim_end_matches('.');
    (!name.is_empty()).then(|| format!("https://{name}"))
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown transport `{0}`: this enclos knows {known}", known = known())]
pub struct UnknownTransport(pub String);

fn known() -> String {
    Transport::ALL
        .iter()
        .map(|t| t.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

impl FromStr for Transport {
    type Err = UnknownTransport;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Transport::ALL
            .into_iter()
            .find(|t| t.as_str() == s)
            .ok_or_else(|| UnknownTransport(s.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transports_parse_and_name_their_header() {
        assert_eq!("tailscale".parse::<Transport>(), Ok(Transport::Tailscale));
        assert!("wireguard".parse::<Transport>().is_err());
        assert_eq!(Transport::Tailscale.login_header(), "Tailscale-User-Login");
        assert_eq!(
            Transport::Tailscale.expose_hint(47100),
            "tailscale serve --bg 47100"
        );
    }

    /// Run by the service manager, the bridge has no terminal's variables,
    /// and the Mac app's program would take it for a person opening the app.
    #[test]
    fn the_mac_apps_program_is_told_to_be_the_command() {
        let command = tailscale_command(Path::new(TAILSCALE_MAC_APP), &["status"]);
        assert!(
            command
                .get_envs()
                .any(|(name, value)| name == "TAILSCALE_BE_CLI"
                    && value == Some(std::ffi::OsStr::new("1")))
        );
    }

    #[test]
    fn the_caller_is_the_last_address_the_proxy_added() {
        assert_eq!(caller_address("100.64.0.9").as_deref(), Some("100.64.0.9"));
        // One the caller sent itself comes first
        assert_eq!(
            caller_address("100.64.0.1, 100.64.0.9").as_deref(),
            Some("100.64.0.9")
        );
        assert_eq!(
            caller_address("[fd7a:115c:a1e0::9]:41000").as_deref(),
            Some("fd7a:115c:a1e0::9")
        );
        assert_eq!(caller_address("--help"), None);
        assert_eq!(caller_address(""), None);
    }

    #[test]
    fn whois_names_the_person_and_the_node() {
        let answer = br#"{
            "Node": {"ID": 7, "StableID": "nPixel1CNTRL", "Name": "pixel.tail1234.ts.net.", "ComputedName": "pixel"},
            "UserProfile": {"ID": 3, "LoginName": "victor@example.com", "DisplayName": "Victor"}
        }"#;
        assert_eq!(
            whois_caller(answer),
            Some(Caller {
                login: "victor@example.com".into(),
                node_id: "nPixel1CNTRL".into(),
                node: "pixel".into(),
            })
        );
        let no_computed_name = br#"{"Node": {"StableID": "n1", "Name": "pixel.ts.net."}, "UserProfile": {"LoginName": "v@example.com"}}"#;
        assert_eq!(whois_caller(no_computed_name).unwrap().node, "pixel.ts.net");
        assert_eq!(whois_caller(br#"{"Node": {"StableID": "n1"}}"#), None);
    }

    #[test]
    fn serve_settings_say_who_reaches_the_port() {
        let exposure = |settings: &str| serve_exposure(settings.as_bytes(), 47100);
        // What `tailscale serve --bg 47100` leaves (Tailscale 1.104.4),
        // next to another program's port.
        let served = r#"{
            "TCP": {"443": {"HTTPS": true}, "8443": {"HTTPS": true}},
            "Web": {
                "mac.tail1234.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:47100"}}},
                "mac.tail1234.ts.net:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:7878"}}}
            }
        }"#;
        assert_eq!(exposure(served), Exposure::Network);
        assert_eq!(exposure("{}"), Exposure::NotServed);
        assert_eq!(
            serve_exposure(served.as_bytes(), 47101),
            Exposure::NotServed
        );
        // A funnel on another program's port is not the bridge's.
        let other_funnelled = served.replacen(
            r#""Web""#,
            r#""AllowFunnel": {"mac.tail1234.ts.net:8443": true}, "Web""#,
            1,
        );
        assert_eq!(exposure(&other_funnelled), Exposure::Network);
        let funnelled = served.replacen(
            r#""Web""#,
            r#""AllowFunnel": {"mac.tail1234.ts.net:443": true}, "Web""#,
            1,
        );
        assert_eq!(
            exposure(&funnelled),
            Exposure::Internet("mac.tail1234.ts.net:443".into())
        );
        // A funnel turned off stays in the settings as `false`.
        let off = funnelled.replace("true}, \"Web\"", "false}, \"Web\"");
        assert_eq!(exposure(&off), Exposure::Network);
        // `tailscale funnel 47100` in a terminal: under `Foreground`.
        let foreground = format!(r#"{{"Foreground": {{"session-1": {funnelled}}}}}"#);
        assert!(matches!(exposure(&foreground), Exposure::Internet(_)));
        // `tailscale serve --tcp 9000 47100`: no proxy names the caller.
        let plain = r#"{"TCP": {"9000": {"TCPForward": "127.0.0.1:47100"}}}"#;
        assert_eq!(exposure(plain), Exposure::Unnamed("9000".into()));
        let both = served.replacen(
            r#""443": {"HTTPS": true}"#,
            r#""443": {"HTTPS": true}, "9000": {"TCPForward": "localhost:47100"}"#,
            1,
        );
        assert_eq!(exposure(&both), Exposure::Unnamed("9000".into()));
        assert!(matches!(exposure("not json"), Exposure::Unknown(_)));
    }

    #[test]
    fn only_internet_and_unnamed_callers_close_the_bridge() {
        assert!(Exposure::Internet("h:443".into()).closes().is_some());
        assert!(Exposure::Unnamed("9000".into()).closes().is_some());
        for open in [
            Exposure::Network,
            Exposure::NotServed,
            Exposure::Unknown("no daemon".into()),
        ] {
            assert_eq!(open.closes(), None, "{open:?}");
        }
    }

    #[test]
    fn a_serve_target_is_matched_by_its_host_and_port() {
        for target in [
            "http://127.0.0.1:47100",
            "127.0.0.1:47100",
            "http://localhost:47100/",
            "https+insecure://LOCALHOST:47100/path",
            "http://[::1]:47100",
        ] {
            assert!(points_at(target, 47100), "{target}");
        }
        for target in [
            "http://127.0.0.1:4710",
            "http://127.0.0.1:471000",
            "http://10.0.0.1:47100",
            "/some/path:47100",
        ] {
            assert!(!points_at(target, 47100), "{target}");
        }
    }

    #[test]
    fn a_command_someone_else_can_change_is_never_run_beside_one_only_root_can() {
        // Which copy root alone can change is given here, since a sandbox
        // may show this test a `/` that is not root's.
        let folder = tempfile::tempdir().unwrap();
        let [system, second, planted, missing] =
            ["system", "second", "planted", "none"].map(|name| folder.path().join(name));
        for copy in [&system, &second, &planted] {
            std::fs::write(copy, "").unwrap();
        }
        let roots = |path: &Path| path == system || path == second;
        // Not after it either: were the trusted copy to fail, the planted
        // one would be the next to run.
        assert_eq!(
            chosen(vec![&planted, &missing, &system, &second], roots),
            vec![system.as_path(), second.as_path()]
        );
        // With no copy only root can change, those there are, in order.
        assert_eq!(
            chosen(vec![&planted, &missing, &system], |_| false),
            vec![planted.as_path(), system.as_path()]
        );
        assert!(chosen(vec![&missing], |_| true).is_empty());
        // Never the PATH: every place is absolute.
        assert!(TAILSCALE_PLACES.iter().all(|p| Path::new(p).is_absolute()));
    }

    #[test]
    fn a_command_or_a_link_to_one_in_a_folder_this_user_writes_is_not_roots_alone() {
        use std::os::unix::fs::PermissionsExt;
        let folder = tempfile::tempdir().unwrap();
        let planted = folder.path().join("tailscale");
        std::fs::write(&planted, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!only_root_changes(&planted));
        // A link this user can point elsewhere, though what it leads to
        // today may be root's.
        let link = folder.path().join("link");
        std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
        assert!(!only_root_changes(&link));
        // A link that leads to itself ends, and is not root's.
        let around = folder.path().join("around");
        std::os::unix::fs::symlink(&around, &around).unwrap();
        assert!(!only_root_changes(&around));
        assert!(!only_root_changes(Path::new("bin/sh")));
        assert!(!only_root_changes(&folder.path().join("none")));
    }

    #[test]
    fn a_system_program_is_roots_alone_where_the_system_folders_are_roots() {
        use std::os::unix::fs::MetadataExt;
        // In a user namespace `/` can belong to someone else; nothing is
        // root's alone there, and the rule cannot be shown.
        let roots = |path: &str| {
            std::fs::metadata(path).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
        };
        if !["/", "/usr", "/usr/bin", "/bin", "/bin/sh"]
            .into_iter()
            .all(roots)
        {
            assert!(!only_root_changes(Path::new("/bin/sh")));
            return;
        }
        assert!(only_root_changes(Path::new("/bin/sh")));
    }

    #[test]
    fn the_address_is_the_dns_name_without_its_dot() {
        let status = br#"{"Self": {"DNSName": "mac.tail1234.ts.net."}}"#;
        assert_eq!(
            dns_name_url(status).as_deref(),
            Some("https://mac.tail1234.ts.net")
        );
        assert_eq!(dns_name_url(br#"{"Self": {"DNSName": ""}}"#), None);
        assert_eq!(dns_name_url(b"not json"), None);
    }
}
