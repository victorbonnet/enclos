//! `enclos app`: the mobile app's side of enclos (ADR 0042). For
//! now `app chat`, which talks to an agent through its app channel from the
//! terminal, the way the bridge will for a phone.

use std::io::BufRead;

use clap::{Args, Subcommand};
use jiff::Timestamp;
use serde_json::{Value, json};

use super::output;
use super::runtime::ChannelTarget;
use enclos::bridge::keys::{approval_key, bridge_keypair};
use enclos::bridge::pausing::HostPausing;
use enclos::bridge::plugin::{PluginError, PluginReader, PluginWriter, connect};
use enclos::bridge::provisioning::Host;
use enclos::bridge::server::{self, AgentSource, AgentWatch};
use enclos::bridge::store::now;
use enclos::bridge::store::{From, LogLine, Store};
use enclos::bridge::transport::{Exposure, Transport};
use enclos::engine::{Engine, printable_line};
use enclos::error::{Error, Result, exit};
use enclos::ids::{new_id, random_bytes};
use enclos::model::audit::Actor;
use enclos::model::plan::{Confirm, Plan};
use enclos_protocol::device::ConversationMessage;
use enclos_protocol::pairing::PairLink;
use enclos_protocol::plugin::{FromBridge, FromPlugin, OutKind};
use enclos_protocol::{ConversationId, MessageId, Person};
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;

#[derive(Args)]
pub struct AppArgs {
    #[command(subcommand)]
    verb: AppVerb,
}

impl AppArgs {
    /// Whether this is `app serve`, the long-running bridge, whose writes
    /// no person waits on.
    pub fn is_service(&self) -> bool {
        matches!(self.verb, AppVerb::Serve { .. })
    }
}

#[derive(Subcommand)]
enum AppVerb {
    /// Talk to an agent through its app channel, from this terminal: each
    /// line typed is a message, and what the agent says is printed,
    /// including what it sends on its own, such as a routine's result.
    Chat {
        /// The agent: `home` for the sandbox's built-in agent, or
        /// `home/main`.
        target: ChannelTarget,
        /// The conversation to go on with; a new one when left out.
        #[arg(long)]
        conversation: Option<String>,
    },
    /// Run the bridge in the background, as a service: now, at each login,
    /// and again if it fails. One that runs as a service already is
    /// replaced, with the port and transport given here.
    Start {
        #[command(flatten)]
        listen: Listen,
    },
    /// Stop the bridge that runs as a service, and remove the service. A
    /// bridge in a terminal is left alone.
    Stop,
    /// Run the bridge in this terminal, until Ctrl-C: it serves paired
    /// devices on the host's loopback, for its transport to put on your
    /// network. `app start` runs it in the background instead.
    Serve {
        #[command(flatten)]
        listen: Listen,
    },
    /// Pair a device: prints a QR code for the enclos app to scan, then
    /// asks you to confirm the device that used it.
    Pair {
        /// The bridge's address on your network; asked of the transport
        /// (`tailscale status`) when left out.
        #[arg(long)]
        url: Option<String>,
        /// How devices reach the bridge: as `app serve --transport`.
        #[arg(long, default_value = "tailscale")]
        transport: Transport,
    },
    /// List the paired devices.
    Devices,
    /// Remove a paired device: it can no longer connect.
    Unpair { device: String },
    /// Show the host's person, whose each agent's Home is: the person of
    /// the first device paired. With a person, make it them instead; they
    /// must have a paired device, and get every Home with what it holds.
    Host { person: Option<String> },
    /// Whether the bridge runs as a service, who can reach the agents, from
    /// which devices, and when each was last seen.
    Status,
    /// The bridge's log: connections, disconnections and refusals.
    Log {
        /// How many lines, the newest last.
        #[arg(short = 'n', default_value_t = 50)]
        lines: i64,
    },
    /// Push to paired devices through FCM (ADR 0065): give the
    /// bridge a key to send with, or take it away.
    Push {
        #[command(subcommand)]
        verb: PushVerb,
    },
}

/// Where the bridge listens.
#[derive(Args)]
struct Listen {
    /// The loopback port to listen on.
    #[arg(long, default_value_t = enclos::model::sandbox::BRIDGE_PORT)]
    port: u16,
    /// How devices reach the bridge, and who it says each caller is;
    /// `tailscale`, through `tailscale serve`, is the only one for now.
    #[arg(long, default_value = "tailscale")]
    transport: Transport,
}

#[derive(Subcommand)]
enum PushVerb {
    /// Give the bridge the service-account key it sends pushes with: the
    /// JSON file Google Cloud gives, of a service account of the app's
    /// Firebase project allowed `cloudmessaging.messages.create` alone. It
    /// replaces any key given before; the running bridge takes it at its
    /// next push. How to set up the project and make the key:
    /// https://github.com/victorbonnet/enclos/blob/main/docs/push-setup.md
    Key {
        /// The key file. Remove it once given: enclos keeps its own copy.
        file: std::path::PathBuf,
    },
    /// Remove the bridge's push key: it sends no push from then on.
    Off,
}

pub fn run(engine: &Engine, by: &Actor, confirm: Confirm, args: AppArgs) -> Result<u8> {
    match args.verb {
        AppVerb::Chat {
            target,
            conversation,
        } => chat(engine, by, target, conversation),
        AppVerb::Start { listen } if confirm == Confirm::DryRun => {
            start_dry_run(engine, listen.port)
        }
        AppVerb::Stop if confirm == Confirm::DryRun => {
            planned(engine, |there, label| match there {
                true => format!("stop the bridge's service, {label}, and remove it"),
                false => "change nothing: the bridge is not a service".to_owned(),
            })
        }
        AppVerb::Start { listen } => start(engine, by, listen),
        AppVerb::Stop => stop(engine, by),
        AppVerb::Serve { listen } => serve(engine, listen.port, listen.transport),
        AppVerb::Pair { url, transport } => pair(engine, by, url, transport, confirm),
        AppVerb::Devices => devices(engine, false),
        AppVerb::Status => devices(engine, true),
        AppVerb::Unpair { device } => unpair(engine, by, &device, confirm),
        AppVerb::Host { person } => host(engine, by, person, confirm),
        AppVerb::Log { lines } => log(engine, lines),
        AppVerb::Push {
            verb: PushVerb::Key { file },
        } => push_key(engine, by, &file, confirm),
        AppVerb::Push {
            verb: PushVerb::Off,
        } => push_off(engine, by, confirm),
    }
}

/// Holds a mutating `app` verb to the global confirmation flags once its
/// validation has run, as the engine holds its own changes (design §10):
/// an invalid request fails with its own error before this is reached, and
/// a verb with nothing to change does not reach it either. `--dry-run`
/// shows what would change and changes nothing (returns false); a plain
/// run refuses, naming the change, until `--yes` makes it (returns
/// true) — enclos never prompts. `what` names the change as the refusal
/// reads it ("{what} needs confirmation"), a gerund; `change` is the same
/// change as the plan reads it ("Would {change}."), a bare infinitive.
fn hold(confirm: Confirm, what: &str, change: &str) -> Result<bool> {
    match confirm {
        Confirm::Yes => Ok(true),
        Confirm::Ask => Err(Error::NeedsConfirmation {
            what: what.to_owned(),
        }),
        Confirm::DryRun => {
            output::show_plan(&Plan {
                changes: vec![change.to_owned()],
                ..Plan::default()
            });
            Ok(false)
        }
    }
}

fn push_key(engine: &Engine, by: &Actor, file: &std::path::Path, confirm: Confirm) -> Result<u8> {
    use enclos::bridge::push;
    let json = push::read_bounded(file)
        .map_err(|e| failed(format!("cannot read {}: {e}", file.display())))?;
    // Checked before the audit entry: a file that is no key changes nothing.
    let project = push::PushKey::parse(&json)
        .map_err(|e| failed(format!("{} cannot be used: {e}", file.display())))?
        .project()
        .to_owned();
    // Validation first: a file that is no key fails with its own error,
    // not with a refusal to confirm.
    if !hold(
        confirm,
        &format!(
            "giving the bridge the push key in {}, for project {project}",
            file.display()
        ),
        &format!(
            "give the bridge the push key in {}, for project {project}",
            file.display()
        ),
    )? {
        return Ok(exit::OK);
    }
    let key = engine.app_access(
        by,
        "app push key",
        project,
        |key: &push::PushKey| format!("pushes go through FCM as {}", key.email()),
        || {
            let key = push::write_key(&engine.app_push_key_path(), &json).map_err(failed)?;
            forget_push_failures(engine)?;
            Ok(key)
        },
    )?;
    match output::json() {
        true => output::emit(&json!({
            "push": "on",
            "project": key.project(),
            "account": key.email(),
        })),
        false => println!(
            "Push on: the bridge sends through FCM as {}, for project {}, from its next push. Remove {}: enclos keeps its own copy.",
            key.email(),
            key.project(),
            file.display()
        ),
    }
    Ok(exit::OK)
}

fn push_off(engine: &Engine, by: &Actor, confirm: Confirm) -> Result<u8> {
    let path = engine.app_push_key_path();
    // A key to remove is a change, held to the confirmation flags; with no
    // key there is nothing to change, so no confirmation is asked, as the
    // engine's own commands hold only their changes.
    if path.exists()
        && !hold(
            confirm,
            "removing the bridge's push key, so it sends no push from now on",
            "remove the bridge's push key, so it sends no push from now on",
        )?
    {
        return Ok(exit::OK);
    }
    // With no key and --dry-run nothing would change: say so without
    // writing even the audit entry.
    if !path.exists() && confirm == Confirm::DryRun {
        return Ok(report_push_off(false));
    }
    let removed = engine.app_access(
        by,
        "app push off",
        "push".to_owned(),
        |removed: &bool| match removed {
            true => "the push key removed".to_owned(),
            false => "no push key to remove".to_owned(),
        },
        || {
            let removed = enclos::bridge::push::remove_key(&path)
                .map_err(|e| failed(format!("cannot remove {}: {e}", path.display())))?;
            forget_push_failures(engine)?;
            Ok(removed)
        },
    )?;
    Ok(report_push_off(removed))
}

fn report_push_off(removed: bool) -> u8 {
    match output::json() {
        true => output::emit(&json!({"push": "off", "removed": removed})),
        false if removed => println!("Push off: the bridge sends no push from now on."),
        false => println!("Push was off already: the bridge has no push key."),
    }
    exit::OK
}

/// Forgets why each device's last push failed, once the key it failed with
/// is replaced or removed: `app status` then says nothing of an old key.
fn forget_push_failures(engine: &Engine) -> Result<()> {
    open_store(engine)?
        .clear_push_failures()
        .map_err(|e| failed(format!("cannot clear the devices' push failures: {e}")))
}

/// Whether the bridge pushes, as `app status` shows it: the key's project,
/// none, or why the key there cannot be used.
fn push_state(engine: &Engine) -> std::result::Result<Option<String>, String> {
    enclos::bridge::push::read_key(&engine.app_push_key_path())
        .map(|key| key.map(|k| k.project().to_owned()))
}

fn failed(what: String) -> Error {
    Error::Session { what }
}

fn open_store(engine: &Engine) -> Result<Store> {
    Store::open(&engine.app_store_path())
        .map_err(|e| failed(format!("cannot open the bridge's database: {e}")))
}

/// Builds the `app start --dry-run` plan after validating the port, before
/// querying the service manager or install label.
fn start_dry_run_plan(port: u16, inspect: impl FnOnce() -> Result<(bool, String)>) -> Result<Plan> {
    Engine::validate_bridge_port(port)?;
    let (there, label) = inspect()?;
    let does = match there {
        true => "replace the bridge's service",
        false => "install the bridge as a service",
    };
    Ok(Plan {
        changes: vec![format!("{does}, {label}, listening on 127.0.0.1:{port}")],
        ..Plan::default()
    })
}

fn start_dry_run(engine: &Engine, port: u16) -> Result<u8> {
    let plan = start_dry_run_plan(port, || {
        let there = engine.bridge_service()? != enclos::engine::BridgeService::NotInstalled;
        Ok((there, engine.bridge_label()?.as_str().to_owned()))
    })?;
    output::show_plan(&plan);
    Ok(exit::OK)
}

/// Shows what `app start` or `app stop` would do, given whether the service
/// is installed and its label.
fn planned(engine: &Engine, change: impl Fn(bool, &str) -> String) -> Result<u8> {
    let there = engine.bridge_service()? != enclos::engine::BridgeService::NotInstalled;
    output::show_plan(&Plan {
        changes: vec![change(there, engine.bridge_label()?.as_str())],
        ..Plan::default()
    });
    Ok(exit::OK)
}

fn start(engine: &Engine, by: &Actor, listen: Listen) -> Result<u8> {
    let Listen { port, transport } = listen;
    let started = engine.start_bridge(by, port, &transport.to_string())?;
    for note in engine.bridge_notes() {
        eprintln!("enclos: {note}");
    }
    if output::json() {
        output::emit(&json!({
            "started": true,
            "replaced": started.replaced,
            "service": started.label.as_str(),
            "port": port,
            "log": started.log.display().to_string(),
        }));
        return Ok(exit::OK);
    }
    println!(
        "The bridge runs in the background on 127.0.0.1:{port}, and starts again at each login. {}",
        reach(transport, port)
    );
    println!(
        "Pair a device with `enclos app pair`. Stop it with `enclos app stop`. Its log: {}",
        started.log.display()
    );
    Ok(exit::OK)
}

fn stop(engine: &Engine, by: &Actor) -> Result<u8> {
    let removed = engine.stop_bridge(by)?;
    match output::json() {
        true => output::emit(&json!({"stopped": removed})),
        false if removed => {
            println!("The bridge is stopped, and no longer starts at login.")
        }
        false => println!(
            "The bridge does not run as a service. One in a terminal (`enclos app serve`) stops with Ctrl-C."
        ),
    }
    Ok(exit::OK)
}

/// The bridge as a service, for `app status`: its word for `--json`, and
/// its line.
fn service_state(engine: &Engine) -> (&'static str, String) {
    use enclos::engine::BridgeService;
    match engine.bridge_service() {
        Ok(BridgeService::Running { pid }) => (
            "running",
            format!("Bridge: runs in the background (process {pid})."),
        ),
        Ok(BridgeService::NotRunning) => (
            "not_running",
            format!(
                "Bridge: its service is installed and does not run now. `enclos app start` starts it again; {} says what happened.",
                engine.bridge_log().display()
            ),
        ),
        Ok(BridgeService::NotInstalled) => (
            "not_installed",
            "Bridge: not a service; `enclos app start` runs it in the background. One may run in a terminal.".to_owned(),
        ),
        Err(e) => (
            "unknown",
            format!("Bridge: cannot tell whether it runs as a service: {e}"),
        ),
    }
}

/// What the transport's own settings say of `port`, not what enclos hopes.
fn reach(transport: Transport, port: u16) -> String {
    match transport.exposure(port) {
        Exposure::Network => format!("{transport} serves it to your network."),
        Exposure::NotServed | Exposure::Unknown(_) => format!(
            "Put it on your network with:\n  {}",
            transport.expose_hint(port)
        ),
        Exposure::Internet(_) | Exposure::Unnamed(_) => {
            format!("{transport} opens it to callers the bridge refuses, as its log says.")
        }
    }
}

fn serve(engine: &Engine, port: u16, transport: Transport) -> Result<u8> {
    // The bridge runs sessions (a model saved, a check), each of which
    // catches signals for good: without this, it would end only by KILL.
    enclos::signals::end_when_free()
        .map_err(|e| failed(format!("the bridge cannot be told to stop: {e}")))?;
    let outgrown = engine.outgrown("bridge", true);
    outgrown.check_at_start(|| engine.runs_as_the_bridge_service())?;
    let key = bridge_keypair(&engine.app_key_path())
        .map_err(|e| failed(format!("cannot read or make the bridge's key: {e}")))?;
    let approvals = approval_key(&engine.app_approval_key_path()).map_err(|e| {
        failed(format!(
            "cannot read or make the bridge's key for runtime approvals: {e}"
        ))
    })?;
    // Opened before the bridge says it listens, let alone that it is ready:
    // without its database it serves nobody, and run as a service it exits
    // with an error, for the service manager to start it again.
    let store = Store::open(&engine.app_store_path()).map_err(|e| {
        failed(format!(
            "the bridge cannot serve: cannot open its database, {}: {e}",
            engine.app_store_path().display()
        ))
    })?;
    let turn = engine.serve_alone(port, &transport.to_string())?;
    // Before the tokens and the transport's settings are read, which can
    // take long: what calls meanwhile waits to be accepted.
    let listener = std::net::TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| failed(format!("the bridge cannot listen on 127.0.0.1:{port}: {e}")))?;
    turn.listening()?;
    // Read again while the bridge runs, as enclos's state changes.
    let watch = AgentWatch::start(AgentSource::of_state(engine.app_layout())).map_err(failed)?;
    // A port open to the internet is said by the bridge as it closes.
    let reach = reach(transport, port);
    eprintln!(
        "The bridge serves {} agent(s) on 127.0.0.1:{port}, through {transport}, and follows the agents given or losing an app channel while it runs. {reach}\nPair a device with `enclos app pair`. Ctrl-C to stop.",
        watch.agents().len(),
    );
    for agent in watch.agents() {
        eprintln!("  {}", agent.name);
    }
    // The name each push carries, which the preview is bound to: the one
    // `app pair` gives the host when it reads the address from the transport.
    let host = push_host(&store, transport);
    drop(store);
    if host == FALLBACK_HOST {
        eprintln!(
            "Pushes call this host `{FALLBACK_HOST}`: the bridge's address could not be read from {transport} as it started, nor before. Previews still open on paired devices."
        );
    }
    match push_state(engine) {
        Ok(Some(project)) => eprintln!("Push: on, through FCM for project {project}."),
        Ok(None) => eprintln!(
            "Push: off until `enclos app push key <file>` gives a key; this bridge takes it without a restart."
        ),
        Err(why) => eprintln!("Push: off: {why}"),
    }
    let executable = std::env::current_exe().map_err(|e| {
        failed(format!(
            "cannot locate enclos for runtime installation: {e}"
        ))
    })?;
    let (store_path, layout) = (engine.app_store_path(), engine.app_layout());
    let push = server::Push {
        key: engine.app_push_key_path(),
        host,
    };
    turn.ready()?;
    // It ends when it cannot serve, or once a later enclos upgraded the
    // state database, which this one can no longer read.
    let (ended, end) = std::sync::mpsc::channel();
    let stopped = ended.clone();
    std::thread::spawn(move || {
        let served = server::serve(
            transport,
            listener,
            store_path,
            layout.clone(),
            key.private.to_vec(),
            approvals,
            watch,
            Host::new(layout.clone(), executable),
            std::sync::Arc::new(HostPausing::new(layout)),
            push,
        );
        let _ = stopped.send(match served {
            Ok(()) => Ok(exit::OK),
            Err(e) => Err(failed(format!(
                "the bridge cannot serve 127.0.0.1:{port}: {e}"
            ))),
        });
    });
    std::thread::spawn(move || {
        let newer = outgrown.wait();
        // A session it runs, such as a model being saved, is recorded first.
        enclos::signals::wait_until_free(std::time::Duration::from_secs(30));
        let _ = ended.send(Err(newer.into()));
    });
    end.recv()
        .unwrap_or_else(|_| Err(failed("the bridge stopped serving".into())))
}

/// The QR code drawn black on bright white when it goes to a terminal: a
/// dark theme would otherwise draw its modules light on dark, which most
/// scanners do not read.
fn terminal_qr(drawn: &str) -> String {
    use std::io::IsTerminal as _;
    if !std::io::stdout().is_terminal() {
        return drawn.to_owned();
    }
    drawn
        .lines()
        .map(|line| format!("\x1b[30;107m{line}\x1b[0m"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The host name a pairing link carries when the bridge's address starts
/// with none a link can hold.
const FALLBACK_HOST: &str = "host";

/// The host's name from the transport's address, else the one last read: a
/// bridge started at login can come before its transport answers.
fn push_host(store: &Store, transport: Transport) -> String {
    push_host_from(store, transport.address())
}

/// [`push_host`] for the address the transport gave, if any.
fn push_host_from(store: &Store, address: Option<String>) -> String {
    // A name read, even `host`, is not the fallback: only no name is.
    let read = address.as_deref().and_then(read_host);
    if let Some(host) = &read {
        let _ = store.keep_host_name(host);
    }
    read.or_else(|| store.host_name().ok().flatten())
        .unwrap_or_else(|| FALLBACK_HOST.to_owned())
}

/// The host name a pairing link carries for the bridge at `url`: the first
/// label of its address, without the port or path that may follow, when it
/// is one a link can hold (`pairing::host_name`), else [`FALLBACK_HOST`].
fn link_host(url: &str) -> String {
    read_host(url).unwrap_or_else(|| FALLBACK_HOST.to_owned())
}

/// The first label of the address at `url` when it is one a link can hold,
/// else none.
fn read_host(url: &str) -> Option<String> {
    url.trim_start_matches("https://")
        .split(['.', ':', '/'])
        .next()
        .filter(|label| enclos_protocol::pairing::host_name(label))
        .map(str::to_owned)
}

fn pair(
    engine: &Engine,
    by: &Actor,
    url: Option<String>,
    transport: Transport,
    confirm: Confirm,
) -> Result<u8> {
    let url = url.or_else(|| transport.address()).ok_or_else(|| {
        failed(format!(
            "cannot read the bridge's address from {transport}: give it with --url {}",
            transport.address_form()
        ))
    })?;
    // Validation first: an address that cannot be read fails with its own
    // error, before anything is written or confirmed.
    if !hold(
        confirm,
        "pairing a device with the bridge: recording a one-time code and showing its link",
        "pair a device with the bridge: record a one-time code and show its link",
    )? {
        return Ok(exit::OK);
    }
    let key = bridge_keypair(&engine.app_key_path())
        .map_err(|e| failed(format!("cannot read or make the bridge's key: {e}")))?;
    let store = open_store(engine)?;
    let host_before = store.host_person().map_err(|e| failed(e.to_string()))?;
    let code = random_bytes(16).map_err(|e| failed(format!("cannot make a code: {e}")))?;
    let expires = now() + 300;
    store
        .add_pairing(&code, expires)
        .map_err(|e| failed(format!("cannot record the code: {e}")))?;
    let host = link_host(&url);
    if host == FALLBACK_HOST {
        eprintln!(
            "The bridge's address {url} starts with no name a pairing link can carry: the app will call this host `{FALLBACK_HOST}`."
        );
    }
    let link = PairLink {
        host,
        url: url.clone(),
        key: key.public,
        code: code.clone(),
        expires: expires as u64,
    }
    .to_link()
    .map_err(|e| failed(e.to_string()))?;
    // An https link opens anywhere (a chat, a note); its page hands the
    // enclos:// link to the app. The QR code keeps the enclos:// link, which
    // the app's scanner reads.
    let page = enclos::bridge::page::link_to_page(&url, &link)
        .ok_or_else(|| failed("cannot make the pairing page's link".to_owned()))?;
    let qr = QrCode::new(link.as_bytes())
        .map_err(|e| failed(format!("cannot draw the QR code: {e}")))?;
    println!(
        "{}",
        terminal_qr(&qr.render::<Dense1x2>().quiet_zone(true).build())
    );
    println!("Scan it with the enclos app, or open this link on the phone:\n  {page}");
    println!("or enter this one in the app: {link}");
    println!("It works once, for 5 minutes, while the bridge runs (`enclos app start`).");
    let request = loop {
        if let Some(request) = store
            .pairing_request(&code)
            .map_err(|e| failed(e.to_string()))?
        {
            break request;
        }
        if now() > expires {
            return Err(failed(
                "the code expired: run `enclos app pair` again".to_owned(),
            ));
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    };
    if host_before.is_none() {
        println!(
            "It is the first device: {} becomes the host's person, whose each agent's Home is.",
            shown(&request.person)
        );
    }
    if let Some(notice) = another_persons_notice(host_before.as_deref(), &request.person) {
        println!("{notice}");
    }
    print!(
        "{} ({transport} login: {}, node: {}) wants to pair. Accept? [y/N] ",
        shown(&request.name),
        shown(&request.person),
        shown(&request.node)
    );
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| failed(e.to_string()))?;
    let accept = matches!(answer.trim(), "y" | "Y" | "yes");
    let left =
        || failed("the device left before it was paired: run `enclos app pair` again".to_owned());
    if !accept {
        if !store
            .decide_pairing(&code, "decline")
            .map_err(|e| failed(e.to_string()))?
        {
            return Err(left());
        }
        println!("Declined: the device is not paired.");
        return Ok(exit::OK);
    }
    // The bridge stores the device only once it reads `accept`, which is
    // written inside the audit entry
    let target = format!(
        "{} ({}, node {})",
        request.name, request.person, request.node
    );
    let device = engine.app_access(
        by,
        "app pair",
        target,
        |device: &String| format!("paired as device {device}"),
        || {
            if !store
                .decide_pairing(&code, "accept")
                .map_err(|e| failed(e.to_string()))?
            {
                // The bridge had its word first: the device left.
                return Err(left());
            }
            // Paired once the device has its answer, which the bridge says.
            for _ in 0..20 {
                match store
                    .pairing_decision(&code)
                    .map_err(|e| failed(e.to_string()))?
                    .as_deref()
                {
                    Some("paired") => {
                        // The bridge records the device it made
                        return store
                            .paired_device(&code)
                            .map_err(|e| failed(e.to_string()))?
                            .ok_or_else(|| {
                                failed(
                                    "the bridge paired a device but did not say which".to_owned(),
                                )
                            });
                    }
                    Some("gone") => return Err(left()),
                    _ => std::thread::sleep(std::time::Duration::from_millis(500)),
                }
            }
            Err(failed(
                "accepted, but the bridge did not answer the device: is the bridge running (`enclos app status`)?"
                    .to_owned(),
            ))
        },
    )?;
    println!("Paired: device {device}.");
    // The bridge names the first device's person before it says `paired`.
    if host_before.is_none()
        && let Ok(Some(host)) = store.host_person()
    {
        println!(
            "{} is the host's person: each agent's Home is theirs (`enclos app host` changes it).",
            shown(&host)
        );
    }
    Ok(exit::OK)
}

fn host(engine: &Engine, by: &Actor, person: Option<String>, confirm: Confirm) -> Result<u8> {
    let store = open_store(engine)?;
    let Some(person) = person else {
        // With no person, `app host` only shows the current one: a read.
        let host = store.host_person().map_err(|e| failed(e.to_string()))?;
        match (output::json(), host) {
            (true, host) => output::emit(&json!({"host_person": host})),
            (false, Some(host)) => {
                println!("{}: each agent's Home is theirs.", shown(&host));
            }
            (false, None) => println!(
                "Nobody yet: the first device paired with `enclos app pair` names the host's person."
            ),
        }
        return Ok(exit::OK);
    };
    let devices = store.devices().map_err(|e| failed(e.to_string()))?;
    if !devices.iter().any(|d| d.person == person) {
        return Err(failed(format!(
            "{} has no paired device: `enclos app devices` lists who has",
            shown(&person)
        )));
    }
    // Validation first: a person with no paired device fails with its own
    // error, not with a refusal to confirm.
    if !hold(
        confirm,
        &format!("making {} the host's person", shown(&person)),
        &format!("make {} the host's person", shown(&person)),
    )? {
        return Ok(exit::OK);
    }
    engine.app_access(
        by,
        "app host",
        person.clone(),
        |_| "the host's person: each agent's Home is theirs".to_owned(),
        || store.set_host(&person).map_err(|e| failed(e.to_string())),
    )?;
    match output::json() {
        true => output::emit(&json!({"host_person": person})),
        false => println!(
            "{} is the host's person: each agent's Home is theirs, with what it holds.",
            shown(&person)
        ),
    }
    Ok(exit::OK)
}

/// Text a device or a caller chose, as the terminal shows it: controls
/// escaped, so it cannot move the cursor or redraw a line, then what
/// `output::for_terminal` escapes (invisible and bidirectional marks). The
/// bridge keeps names plain already; this covers rows stored before it did.
fn shown(text: &str) -> String {
    let escaped: String = text
        .chars()
        .map(|c| match c {
            '\u{0}'..='\u{1f}' => format!("\\u{:04x}", c as u32),
            c => c.to_string(),
        })
        .collect();
    output::for_terminal(&escaped)
}

fn when(seconds: Option<i64>) -> String {
    match seconds {
        None => "never".to_owned(),
        Some(at) => {
            let ago = (now() - at).max(0);
            match ago {
                0..60 => "just now".to_owned(),
                60..3600 => format!("{} min ago", ago / 60),
                3600..86400 => format!("{} h ago", ago / 3600),
                _ => format!("{} d ago", ago / 86400),
            }
        }
    }
}

/// A time of the bridge's database, seconds since the Unix epoch, as the
/// other documents give one.
fn instant(seconds: i64) -> Value {
    match Timestamp::from_second(seconds) {
        Ok(at) => json!(at.to_string()),
        Err(_) => json!(seconds),
    }
}

/// A device's push, as `app status` shows it: `none` without a token,
/// `failing` with why, or `ready`.
fn device_push(
    store: &Store,
    device: &enclos::bridge::store::Device,
) -> Result<(&'static str, Option<String>)> {
    if device.push_token.is_none() {
        return Ok(("none", None));
    }
    let failure = store
        .push_failure(&device.id)
        .map_err(|e| failed(format!("cannot read how {}'s pushes went: {e}", device.id)))?;
    Ok(match failure {
        Some(why) => ("failing", Some(why)),
        None => ("ready", None),
    })
}

/// `app devices`, and with `status`, whether the bridge pushes and how
/// each device's pushes go.
fn devices(engine: &Engine, status: bool) -> Result<u8> {
    let store = open_store(engine)?;
    let devices = store.devices().map_err(|e| failed(e.to_string()))?;
    let push = status.then(|| push_state(engine));
    let service = status.then(|| service_state(engine));
    // Each device's push, for `app status`: none for `app devices`.
    let pushes = match status {
        true => devices
            .iter()
            .map(|d| device_push(&store, d).map(Some))
            .collect::<Result<Vec<_>>>()?,
        false => vec![None; devices.len()],
    };
    if output::json() {
        let mut out = json!({
            "devices": devices.iter().zip(&pushes).map(|(d, pushes)| {
                let mut device = json!({
                    "device": d.id,
                    "name": d.name,
                    "person": d.person,
                    "paired_at": instant(d.paired),
                    "seen_at": d.seen.map(instant),
                });
                if let Some((state, why)) = pushes {
                    device["push"] = json!(state);
                    device["push_failure"] = json!(why);
                }
                device
            }).collect::<Vec<_>>(),
        });
        if let Some((state, _)) = &service {
            out["bridge"] = json!({"service": state});
        }
        match &push {
            Some(Ok(Some(project))) => out["push"] = json!({"on": true, "project": project}),
            Some(Ok(None)) => out["push"] = json!({"on": false}),
            Some(Err(why)) => out["push"] = json!({"on": false, "error": why}),
            None => {}
        }
        output::emit(&out);
        return Ok(exit::OK);
    }
    if let Some((_, line)) = &service {
        println!("{line}");
    }
    match &push {
        Some(Ok(Some(project))) => println!("Push: on, through FCM for project {project}."),
        Some(Ok(None)) => println!(
            "Push: off. Give the bridge a key with `enclos app push key <file>` (how to make one: docs/push-setup.md); meanwhile a device gets what came at its next sync."
        ),
        Some(Err(why)) => println!("Push: off: {why}"),
        None => {}
    }
    if devices.is_empty() {
        println!("No paired device: pair one with `enclos app pair`.");
    }
    for (d, pushes) in devices.into_iter().zip(pushes) {
        let pushes = match pushes {
            Some((state, Some(why))) => format!(", push {state}: {}", shown(&why)),
            Some((state, None)) => format!(", push {state}"),
            None => String::new(),
        };
        println!(
            "{}  {}  {}  paired {}, seen {}{pushes}",
            d.id,
            shown(&d.name),
            shown(&d.person),
            when(Some(d.paired)),
            when(d.seen)
        );
    }
    Ok(exit::OK)
}

fn unpair(engine: &Engine, by: &Actor, device: &str, confirm: Confirm) -> Result<u8> {
    let store = open_store(engine)?;
    // Validation first: a device that is not paired fails with its own
    // error, not with a refusal to confirm.
    let found = store.device(device).map_err(|e| failed(e.to_string()))?;
    let Some(found) = found else {
        return Err(failed(format!(
            "no paired device {device}: `enclos app devices` lists them"
        )));
    };
    let person = Some(found.person);
    if !hold(
        confirm,
        &format!("unpairing device {device}, which can then no longer connect"),
        &format!("unpair device {device}, which can then no longer connect"),
    )? {
        return Ok(exit::OK);
    }
    // A connected device's session ends once its row is gone: the bridge
    // looks for it before each message
    engine.app_access(
        by,
        "app unpair",
        device.to_owned(),
        |_| "removed: it can no longer connect".to_owned(),
        || match store.remove_device(device) {
            Ok(true) => Ok(()),
            Ok(false) => Err(failed(format!(
                "no paired device {device}: `enclos app devices` lists them"
            ))),
            Err(e) => Err(failed(e.to_string())),
        },
    )?;
    let _ = store.log(Some(device), None, "unpaired", None);
    match output::json() {
        true => output::emit(&json!({"device": device, "removed": true})),
        false => println!("Device {device} removed: it can no longer connect."),
    }
    // The host's person stays so with no device left (ADR 0044): their
    // Homes keep what comes, for when they pair again.
    if let Some(person) = person
        && store.host_person().ok().flatten().as_deref() == Some(person.as_str())
        && !store
            .devices()
            .unwrap_or_default()
            .iter()
            .any(|d| d.person == person)
    {
        eprintln!(
            "{} stays the host's person, with no paired device: each agent's Home keeps what comes until they pair again, or `enclos app host <person>` gives it to another.",
            shown(&person)
        );
    }
    Ok(exit::OK)
}

fn log(engine: &Engine, lines: i64) -> Result<u8> {
    let store = open_store(engine)?;
    let lines = store.log_lines(lines).map_err(|e| failed(e.to_string()))?;
    if output::json() {
        output::emit(&json!({
            "log": lines.iter().map(|l| json!({
                "at": instant(l.at),
                "event": l.event,
                "device": l.device,
                "person": l.person,
                "reason": l.reason,
            })).collect::<Vec<_>>(),
        }));
        return Ok(exit::OK);
    }
    for line in lines {
        println!("{}", log_line(&line));
    }
    Ok(exit::OK)
}

/// One line of the bridge's log for the terminal. Its fields can come from
/// a device or an agent's runtime, such as a routine's id, so each is
/// escaped: none can start another line or send the terminal an escape
/// sequence.
fn log_line(line: &LogLine) -> String {
    format!(
        "{}  {}  {}  {}{}",
        when(Some(line.at)),
        printable_line(&line.event),
        printable_line(line.device.as_deref().unwrap_or("-")),
        printable_line(line.person.as_deref().unwrap_or("-")),
        line.reason
            .as_deref()
            .map(|r| format!("  ({})", printable_line(r)))
            .unwrap_or_default()
    )
}

fn chat(
    engine: &Engine,
    by: &Actor,
    target: ChannelTarget,
    conversation: Option<String>,
) -> Result<u8> {
    let ChannelTarget { sandbox, agent } = target;
    let agent = match agent {
        Some(agent) => agent.to_string(),
        None => engine
            .default_agent(&sandbox)?
            .ok_or_else(|| {
                failed(format!(
                    "sandbox {sandbox}'s runtime has no default agent: name one with `enclos app chat {sandbox}/<agent>`"
                ))
            })?
            .to_string(),
    };
    let endpoint = engine.app_endpoint(&sandbox, &agent)?;
    let store = Store::open(&engine.app_store_path())
        .map_err(|e| failed(format!("cannot open the bridge's database: {e}")))?;
    let person = Person::new(format!("{}@{}", by.user, by.host))
        .map_err(|e| failed(format!("cannot name you as a person: {e}")))?;
    let conversation = match conversation {
        Some(c) => c,
        None => new_id().map_err(|e| failed(format!("cannot make a conversation id: {e}")))?,
    };
    let conversation = ConversationId::new(conversation)
        .map_err(|e| failed(format!("not a conversation id: {e}")))?;
    let (with_sandbox, with_agent, owner) = store
        .conversation(
            conversation.as_str(),
            sandbox.as_str(),
            &agent,
            person.as_str(),
        )
        .map_err(|e| failed(format!("cannot record the conversation: {e}")))?;
    resumable(
        conversation.as_str(),
        (&with_sandbox, &with_agent, &owner),
        (sandbox.as_str(), &agent, person.as_str()),
    )
    .map_err(failed)?;
    let plugin_error = |e: PluginError| failed(e.to_string());
    // The Home the bridge chose for the agent (ADR 0067).
    let home = store
        .home_of(&format!("{sandbox}/{agent}"))
        .map_err(|e| failed(format!("cannot read the bridge's database: {e}")))?
        .ok_or_else(|| {
            failed(format!(
                "{sandbox}/{agent} was forgotten in the app: set up its app channel again with `enclos runtime configure --channel app`"
            ))
        })?;
    let (hello, mut reader, mut writer) =
        connect(&endpoint.socket, endpoint.token.expose(), &home).map_err(plugin_error)?;
    eprintln!(
        "Talking to {sandbox}/{agent} ({}) in conversation {conversation}; Ctrl-D to stop.",
        printable_line(&hello.runtime)
    );

    // What the agent sends, printed as it comes and stored, then
    // acknowledged so its plugin drops it from its outbox.
    let store_path = engine.app_store_path();
    let mut acks = writer_ack(&mut writer)?;
    let (with, at) = (sandbox.to_string(), agent.clone());
    let printer = std::thread::spawn(move || -> std::result::Result<(), String> {
        let store = Store::open(&store_path).map_err(|e| e.to_string())?;
        let stdout = std::io::stdout();
        read_agent(
            &mut reader,
            &store,
            &mut acks,
            &mut stdout.lock(),
            &with,
            &at,
        )
    });

    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| failed(format!("cannot read what you type: {e}")))?;
        let text = line.trim();
        if text.is_empty() {
            continue;
        }
        // Stored first, so what the agent has is in the history.
        let id = new_id()
            .ok()
            .and_then(|id| MessageId::new(id).ok())
            .ok_or_else(|| failed("cannot make a message id".to_owned()))?;
        let whole = ConversationMessage {
            heard: None,
            voice: None,
            spoken: false,
            suggested_replies: Vec::new(),
            question: None,
            held_task: None,
            task_event: None,
            routine: None,
            conversation: conversation.clone(),
            agent: format!("{sandbox}/{agent}"),
            from: person.to_string(),
            text: text.to_owned(),
            kind: "message".to_owned(),
            time: now(),
            seq: 0,
            attachments: Vec::new(),
        };
        store
            .add_pieces(
                &server::pieces(&id, &whole).map_err(failed)?,
                conversation.as_str(),
                &From::Person(person.to_string()),
                "message",
                &[],
            )
            .map_err(|e| failed(format!("cannot store your message: {e}")))?;
        writer
            .send_with_id(id, typed_message(&conversation, &person, text))
            .map_err(plugin_error)?;
    }
    // End of input: close the connection itself, so the reading thread
    // sees its end and the plugin is free for the bridge.
    writer.shutdown();
    drop(writer);
    match printer.join() {
        Ok(Ok(())) => Ok(exit::OK),
        Ok(Err(e)) => Err(failed(e)),
        Err(_) => Err(failed("the reading thread stopped".to_owned())),
    }
}

/// What `person` typed in `app chat`, as the plugin gets it. Not from the
/// host's person (`host: false`): this terminal speaks on the plugin's
/// socket as any program holding the agent's token can, and the runtime's
/// approval commands typed here are answered by the plugin and never run,
/// like everyone's: a runtime approval is decided with a paired device's
/// buttons alone (ADR 0060).
fn typed_message(conversation: &ConversationId, person: &Person, text: &str) -> FromBridge {
    FromBridge::MessageIn {
        spoken: false,
        conversation: conversation.clone(),
        person: person.clone(),
        text: text.to_owned(),
        host: Some(false),
        files: Vec::new(),
        signed: None,
    }
}

/// Whether a conversation, as stored (`sandbox`, `agent`, owner), may go
/// on with this agent for this person. A conversation is one exchange with
/// one agent: another agent's replies would land in its history.
fn resumable(
    conversation: &str,
    stored: (&str, &str, &str),
    wanted: (&str, &str, &str),
) -> std::result::Result<(), String> {
    let (sandbox, agent, owner) = stored;
    if owner != wanted.2 {
        return Err(format!(
            "conversation {conversation} is {owner}'s, not yours"
        ));
    }
    if (sandbox, agent) != (wanted.0, wanted.1) {
        return Err(format!(
            "conversation {conversation} is with {sandbox}/{agent}: carry it on with `enclos app chat {sandbox}/{agent} --conversation {conversation}`"
        ));
    }
    Ok(())
}

/// What the agent sends, until its plugin closes the connection: each
/// message stored, printed to `out` and acknowledged, so the plugin drops
/// it from its outbox. Only messages in a conversation of this agent's
/// (`sandbox`/`agent`) are kept: one naming another agent's conversation
/// is acknowledged and dropped, with a note, since its history is not this
/// agent's to write. The text is the sandbox's, so it is printed escaped,
/// line by line; the stored text stays as sent.
fn read_agent(
    reader: &mut PluginReader,
    store: &Store,
    acks: &mut PluginWriter,
    out: &mut impl std::io::Write,
    sandbox: &str,
    agent: &str,
) -> std::result::Result<(), String> {
    while let Some(message) = reader.receive().map_err(|e| e.to_string())? {
        let FromPlugin::MessageOut {
            conversation,
            text,
            kind,
            ..
        } = &message.body
        else {
            continue;
        };
        // A task event is kept here as its text alone, a `notify`, as a
        // bridge keeps one whose task it cannot use (ADR 0071).
        let kind = match kind {
            OutKind::Reply => "reply",
            OutKind::Notify | OutKind::TaskEvent => "notify",
            OutKind::Status => "status",
        };
        let ours = store
            .conversation_of(conversation.as_str())
            .map_err(|e| e.to_string())?
            .is_some_and(|(s, a, _)| s == sandbox && a == agent);
        let shown = |text: &str| {
            text.split('\n')
                .map(printable_line)
                .collect::<Vec<_>>()
                .join("\n")
        };
        if !ours {
            let _ = writeln!(
                out,
                "\n[dropped: {sandbox}/{agent} sent a message to conversation {}, which is not one of its own]",
                printable_line(conversation.as_str())
            );
        } else if store
            .add_pieces(
                // In pieces a device can sync
                &server::pieces(
                    &message.id,
                    &ConversationMessage {
                        heard: None,
                        voice: None,
                        spoken: false,
                        suggested_replies: Vec::new(),
                        question: None,
                        held_task: None,
                        task_event: None,
                        routine: None,
                        conversation: conversation.clone(),
                        agent: format!("{sandbox}/{agent}"),
                        from: "agent".to_owned(),
                        text: text.clone(),
                        kind: kind.to_owned(),
                        time: now(),
                        seq: 0,
                        attachments: Vec::new(),
                    },
                )?,
                conversation.as_str(),
                &From::Agent,
                kind,
                &[],
            )
            .map_err(|e| e.to_string())?
            .is_some()
        {
            let _ = match kind {
                "notify" => writeln!(
                    out,
                    "\n[{}, on its own] {}",
                    printable_line(conversation.as_str()),
                    shown(text)
                ),
                "status" => writeln!(
                    out,
                    "\n[{}, runtime] {}",
                    printable_line(conversation.as_str()),
                    shown(text)
                ),
                _ => writeln!(out, "\n{}", shown(text)),
            };
        }
        acks.ack(&message.id).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// A second writer on the same connection, for the acknowledgements the
/// reading thread sends.
fn writer_ack(
    writer: &mut enclos::bridge::plugin::PluginWriter,
) -> Result<enclos::bridge::plugin::PluginWriter> {
    writer.try_clone().map_err(|e| Error::Session {
        what: format!("cannot share the connection to the agent: {e}"),
    })
}

/// What the terminal says before the question when the login asking to
/// pair is not the host's person: the bridge shows such a person no agent
/// until sharing (ADR 0043, proposed) is built, so the device would pair
/// and then show nothing. `None` for the host's person's own device, and
/// for the first device, which names that person.
fn another_persons_notice(host: Option<&str>, person: &str) -> Option<String> {
    let host = host.filter(|host| *host != person)?;
    Some(format!(
        "This login is not the host's person ({}). enclos does not yet share agents with \
         other people: once paired, this device is shown no agent and can talk to none. \
         To use the app as this login, make it the host's person with `enclos app host <login>`.",
        shown(host)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The terminal says what accepting grants only when the login asking
    /// is not the host's person, and names that person.
    #[test]
    fn pairing_another_persons_device_says_what_it_grants() {
        assert_eq!(another_persons_notice(None, "a@example.com"), None);
        assert_eq!(
            another_persons_notice(Some("a@example.com"), "a@example.com"),
            None
        );
        let notice = another_persons_notice(Some("a@example.com"), "b@example.com").unwrap();
        assert!(notice.contains("a@example.com"), "{notice}");
        assert!(notice.contains("shown no agent"), "{notice}");
    }

    /// A link's host name is the address's first label, never its port or
    /// path, and one a link can carry, else the fallback.
    #[test]
    fn a_links_host_is_the_addresss_first_label() {
        for (url, host) in [
            ("https://mac.tail1234.ts.net", "mac"),
            ("https://mac:8443", "mac"),
            ("https://mac/x", "mac"),
            ("https://", FALLBACK_HOST),
            ("https://my_mac-2.tail.ts.net", "my_mac-2"),
        ] {
            assert_eq!(link_host(url), host, "{url}");
        }
        let long = format!("https://{}.tail.ts.net", "m".repeat(64));
        assert_eq!(link_host(&long), FALLBACK_HOST);
        let longest = format!("https://{}.tail.ts.net", "m".repeat(63));
        assert_eq!(link_host(&longest), "m".repeat(63));
    }

    /// A push carries the host name read from the transport's address, even
    /// when that name is `host`, and keeps it; the name last read stands in
    /// only when the address is missing or starts with no name a link holds.
    #[test]
    fn a_pushs_host_is_the_one_read_now_else_the_one_kept() {
        let folder = tempfile::tempdir().unwrap();
        let store = Store::open(&folder.path().join("app.db")).unwrap();
        // Nothing read, nothing kept: the fallback.
        assert_eq!(push_host_from(&store, None), FALLBACK_HOST);
        assert_eq!(
            push_host_from(&store, Some("https://".into())),
            FALLBACK_HOST
        );
        assert_eq!(store.host_name().unwrap(), None);
        // A name read is kept.
        assert_eq!(
            push_host_from(&store, Some("https://laptop.tail.ts.net".into())),
            "laptop"
        );
        assert_eq!(store.host_name().unwrap().as_deref(), Some("laptop"));
        // No address, or one with no name a link holds: the one kept.
        assert_eq!(push_host_from(&store, None), "laptop");
        assert_eq!(push_host_from(&store, Some("https://".into())), "laptop");
        let long = format!("https://{}.tail.ts.net", "m".repeat(64));
        assert_eq!(push_host_from(&store, Some(long)), "laptop");
        assert_eq!(store.host_name().unwrap().as_deref(), Some("laptop"));
        // A valid name that happens to be `host` replaces the one kept.
        assert_eq!(
            push_host_from(&store, Some("https://host.example".into())),
            "host"
        );
        assert_eq!(store.host_name().unwrap().as_deref(), Some("host"));
    }

    /// A stand-in plugin: answers the hello, sends `messages`, and closes
    /// once each is acknowledged; the acknowledged ids come back.
    fn plugin_sending(
        socket: &std::path::Path,
        messages: Vec<(&'static str, &'static str, &'static str, OutKind)>,
    ) -> std::thread::JoinHandle<Vec<String>> {
        use enclos_protocol::plugin::{FromBridge, decode_from_bridge};
        use enclos_protocol::{Envelope, MessageId, encode_line};
        use std::io::Write;
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut out = stream.try_clone().unwrap();
            let mut lines = std::io::BufReader::new(stream);
            let mut line = Vec::new();
            lines.read_until(b'\n', &mut line).unwrap();
            let mut send = |id: &str, body: FromPlugin| {
                out.write_all(&encode_line(&Envelope::new(
                    MessageId::new(id).unwrap(),
                    body,
                )))
                .unwrap();
            };
            send(
                "h-1",
                FromPlugin::Hello {
                    runtime: "hermes".into(),
                    agent: "main".into(),
                    capabilities: vec![],
                },
            );
            for (id, conversation, text, kind) in &messages {
                send(
                    id,
                    FromPlugin::MessageOut {
                        spoken: false,
                        suggested_replies: Vec::new(),
                        conversation: ConversationId::new(*conversation).unwrap(),
                        text: (*text).into(),
                        kind: *kind,
                        reply_to: None,
                        attachments: vec![],
                        task_event: None,
                        routine: None,
                    },
                );
            }
            let mut acked = Vec::new();
            while acked.len() < messages.len() {
                line.clear();
                if lines.read_until(b'\n', &mut line).unwrap() == 0 {
                    break;
                }
                if let FromBridge::Ack { of } = decode_from_bridge(&line).unwrap().body {
                    acked.push(of.as_str().to_owned());
                }
            }
            acked
        })
    }

    #[test]
    fn the_chat_keeps_its_agents_messages_only_and_prints_them_escaped() {
        let folder = tempfile::tempdir().unwrap();
        let socket = folder.path().join("main.sock");
        let store = Store::open(&folder.path().join("app.db")).unwrap();
        store
            .conversation("c-1", "lab", "main", "victor@mac")
            .unwrap();
        store
            .conversation("home.work.default", "work", "default", "victor@mac")
            .unwrap();
        let plugin = plugin_sending(
            &socket,
            vec![
                (
                    "m-1",
                    "c-1",
                    "line one\nline two \x1b]52;c;cGFzdGU=\x07\u{202e}",
                    OutKind::Reply,
                ),
                (
                    "m-2",
                    "home.work.default",
                    "I am work/default",
                    OutKind::Notify,
                ),
                ("m-3", "c-1", "the weather", OutKind::Notify),
            ],
        );
        let (_, mut reader, writer) = connect(&socket, "t0ken", "home.lab.main").unwrap();
        let mut acks = writer.try_clone().unwrap();
        let mut printed = Vec::new();
        let done = std::thread::spawn(move || {
            let r = read_agent(&mut reader, &store, &mut acks, &mut printed, "lab", "main");
            (r, printed, store)
        });
        // Every message is acknowledged, the dropped one included
        assert_eq!(plugin.join().unwrap(), ["m-1", "m-2", "m-3"]);
        writer.shutdown();
        let (ended, printed, store) = done.join().unwrap();
        ended.unwrap();
        let printed = String::from_utf8(printed).unwrap();
        // Line breaks kept, the escape and the override shown, not run
        assert!(printed.contains("line one\nline two "), "{printed}");
        assert!(
            !printed.contains('\x1b') && !printed.contains('\u{202e}'),
            "{printed}"
        );
        assert!(printed.contains("\\u{1b}]52"), "{printed}");
        assert!(
            printed.contains("[c-1, on its own] the weather"),
            "{printed}"
        );
        assert!(
            printed.contains("[dropped: lab/main sent a message to conversation home.work.default"),
            "{printed}"
        );
        assert!(!printed.contains("I am work/default"), "{printed}");
        // Stored: this agent's two, as sent; nothing in work/default's
        let mine = store.since("victor@mac", 0).unwrap();
        assert_eq!(
            mine.iter()
                .map(|m| m.conversation.as_str())
                .collect::<Vec<_>>(),
            ["c-1", "c-1"]
        );
        assert!(mine[0].text.contains('\x1b'));
    }

    #[test]
    fn text_from_a_device_cannot_redraw_the_terminal() {
        assert_eq!(shown("Pixel 9"), "Pixel 9");
        assert_eq!(
            shown("Pixel\r\x1b[2Kok\u{202e}"),
            "Pixel\\u000d\\u001b[2Kok\\u202e"
        );
    }

    #[test]
    fn what_is_typed_in_the_chat_is_not_the_hosts_persons() {
        let conversation = ConversationId::new("c-1").unwrap();
        let person = Person::new("alice@mac").unwrap();
        for text in ["/approve always", "hello"] {
            assert_eq!(
                typed_message(&conversation, &person, text),
                FromBridge::MessageIn {
                    spoken: false,
                    conversation: conversation.clone(),
                    person: person.clone(),
                    text: text.into(),
                    host: Some(false),
                    files: Vec::new(),
                    signed: None,
                }
            );
        }
    }

    #[test]
    fn a_conversation_goes_on_only_with_its_own_agent_and_person() {
        let stored = ("lab", "main", "victor@mac");
        assert!(resumable("c-1", stored, ("lab", "main", "victor@mac")).is_ok());
        let other_agent = resumable("c-1", stored, ("lab", "scout", "victor@mac")).unwrap_err();
        assert!(other_agent.contains("is with lab/main"), "{other_agent}");
        assert!(resumable("c-1", stored, ("work", "main", "victor@mac")).is_err());
        let other_person = resumable("c-1", stored, ("lab", "main", "alice@mac")).unwrap_err();
        assert!(other_person.contains("victor@mac's"), "{other_person}");
    }

    #[test]
    fn a_log_line_cannot_forge_another_or_reach_the_terminal_raw() {
        let line = LogLine {
            at: 0,
            device: Some("phone\u{1b}[2J".into()),
            person: None,
            event: "routine.create".into(),
            reason: Some(
                "lab/coder new confirmed as x\n1970-01-01  unpaired  phone  -\u{1b}]52;c;eA==\u{7}"
                    .into(),
            ),
        };
        let shown = log_line(&line);
        assert!(!shown.chars().any(char::is_control), "{shown}");
        assert!(shown.contains("phone\\u{1b}[2J"), "{shown}");
        assert!(shown.contains("confirmed as x\\n1970-01-01"), "{shown}");
    }

    /// The hold a mutating verb takes once its validation has run, as the
    /// other commands hold their changes: `--yes` proceeds, a plain run
    /// refuses naming the change, and `--dry-run` shows the plan and
    /// proceeds no further.
    #[test]
    fn a_mutating_verb_honors_the_confirmation_flags() {
        assert!(hold(Confirm::Yes, "changing something", "change something").unwrap());
        let refused = hold(Confirm::Ask, "changing something", "change something").unwrap_err();
        match &refused {
            Error::NeedsConfirmation { what } => assert_eq!(what, "changing something"),
            other => panic!("not a refusal to confirm: {other:?}"),
        }
        assert!(!hold(Confirm::DryRun, "changing something", "change something").unwrap());
    }

    #[test]
    fn app_start_dry_run_rejects_port_zero_without_producing_a_plan() {
        let mut inspected = false;
        let error = start_dry_run_plan(0, || {
            inspected = true;
            Ok((false, "enclos.test.bridge".into()))
        })
        .unwrap_err();
        assert!(
            !inspected,
            "port validation must run before service queries"
        );
        assert!(
            error
                .to_string()
                .contains("give --port a number from 1 to 65535"),
            "{error}"
        );
    }

    #[test]
    fn app_start_dry_run_plans_install_and_replace_for_valid_port() {
        let install =
            start_dry_run_plan(8443, || Ok((false, "enclos.test.bridge".into()))).unwrap();
        assert_eq!(
            install.changes,
            vec![
                "install the bridge as a service, enclos.test.bridge, listening on 127.0.0.1:8443"
            ]
        );
        assert!(install.create.is_empty());

        let replace = start_dry_run_plan(8443, || Ok((true, "enclos.test.bridge".into()))).unwrap();
        assert_eq!(
            replace.changes,
            vec!["replace the bridge's service, enclos.test.bridge, listening on 127.0.0.1:8443"]
        );
        assert!(replace.create.is_empty());
    }
}
