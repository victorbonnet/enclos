//! The bridge's device leg (ADR 0042; `docs/protocol.md`, The
//! device leg): a WebSocket listener on the host's loopback, which its
//! transport puts on the person's network (`tailscale serve`, the only one
//! for now). Each connection is a Noise session with a paired device, or
//! one that is pairing; each agent's app channel is a plugin connection the
//! bridge keeps open.
//!
//! Who calls is what the transport says, in its login and address
//! headers: the bridge listens on loopback only, where nothing else of the
//! network reaches it. A connection without them is refused, and so is one
//! whose person or node is not the device's own (`docs/protocol.md`,
//! Handshake).
//!
//! A person's message is stored before it goes to the agent, and stays
//! pending until the plugin acknowledges it: while the agent cannot be
//! reached, the bridge tries again, with the same id, until it can.

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "task_event_tests.rs"]
mod task_event_tests;

#[path = "agent_names.rs"]
mod agent_names;
#[path = "approvals.rs"]
mod approvals;
#[path = "artefacts.rs"]
mod artefacts;
#[path = "audit.rs"]
mod audit;
#[path = "authority.rs"]
mod authority;
#[path = "avatars.rs"]
mod avatars;
pub(crate) use avatars::normalize as normalize_photo;
#[path = "decision_projection.rs"]
mod decision_projection;
#[path = "deletions.rs"]
mod deletions;
#[path = "forget.rs"]
mod forget;
#[path = "group_turns.rs"]
mod group_turns;
#[path = "held_attachments.rs"]
mod held_attachments;
#[path = "held_tasks.rs"]
mod held_tasks;
#[path = "host_update_requests.rs"]
mod host_update_requests;
pub use host_update_requests::run_paired_update;

#[path = "incoming.rs"]
mod incoming;
#[path = "models.rs"]
mod models;
#[path = "needs_you.rs"]
mod needs_you;
#[path = "open_items.rs"]
mod open_items;
#[path = "policy.rs"]
mod policy;
#[path = "questions.rs"]
mod questions;
#[path = "routines.rs"]
mod routines;
#[path = "runtime_updates.rs"]
mod runtime_updates;
#[path = "runtime_usage.rs"]
mod runtime_usage;
#[path = "served.rs"]
mod served;
#[path = "task_board_proxy.rs"]
mod task_board_proxy;
#[path = "task_boards.rs"]
mod task_boards;
#[path = "task_details.rs"]
mod task_details;
#[path = "tasks.rs"]
mod tasks;

use enclos_protocol::voice::VoiceConversation;
use std::collections::{HashMap, HashSet};
use std::net::{TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use enclos_protocol::device::{
    ATTACHMENT_CHUNK, AgentInfo, Attachment, ConversationInfo, ConversationMessage, FromDevice,
    GroupState, MAX_DEVICE_MESSAGE, MemberTurn, ToDevice, commands_for_devices, decode_from_device,
    split_text,
};
use enclos_protocol::noise::{MAX_NOISE_MESSAGE, Responder, Session};
use enclos_protocol::pairing::{Signed, check_proof, check_signature, decode, encode};
use enclos_protocol::plugin::{
    Capability, Command, ErrorBody, ErrorCode, FromBridge, FromPlugin, OutAttachment, OutKind,
    ToolStep,
};
use enclos_protocol::usage::{
    CallUsage, MAX_CALLS, MAX_MODEL_CHARS, MAX_MODEL_PROVIDER_CHARS, UsageUpdate,
};
use enclos_protocol::{ConversationId, DecodeError, Envelope, MessageId, Person, encode_line};
use tungstenite::handshake::server::{Request, Response};
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{Message, WebSocket};

use super::groups::{
    Discussion, Ended, MAX_MEMBERS, MAX_ROUNDS, MIN_MEMBERS, Said, TURN_TIMEOUT, prompt, turn_id,
};
use super::pace::Pace;
use super::pausing::Pausing;
use super::plugin::{self, PluginCloser, PluginError, PluginWriter, connect_within};
use super::provisioning::{Completed, Host, Operation};
#[cfg(test)]
use super::store::home_id;
use super::store::{
    Acked, Added, BY_AGENT, BY_PERSON, Conversation, Device, From, MAX_ATTACHMENT_NAME_CHARS,
    PairingRequest, Store, StoredAttachment, attachment_mime, attachment_name, conversation_title,
    is_home, now,
};
use super::text::plain;
use super::transport::{Caller, Exposure, Transport, caller_address};
use crate::ids::{new_id, random_bytes};
use crate::runtime::home::{open_folder, open_home};

/// How long a pairing waits for the terminal's answer.
const PAIRING_WAIT: Duration = Duration::from_secs(120);

/// How often the bridge tries again to give pending messages to agents.
const RETRY: Duration = Duration::from_secs(10);

/// How long a caller has, from connecting, to send its first message
/// (`auth` or `pair.request`). Shorter in tests, which wait it out, but
/// long enough that a slow machine sets up its 16 waiting callers within it.
const HANDSHAKE: Duration = Duration::from_secs(if cfg!(test) { 10 } else { 30 });

/// How long a write to a device may make no progress (`SO_SNDTIMEO`, which
/// times each system call, not each message) before its session ends
/// ([`STALLED`]): a device that stopped reading would otherwise hold its
/// session's thread, and its queue would grow. Shorter in tests.
const WRITE_WAIT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 30 });

/// Connections not yet authenticated at once: any login of the tailnet
/// gets that far, so they are few, and a caller past them is closed.
const MAX_WAITING: usize = 64;

/// How many of them one caller's address may hold, so that one node of the
/// tailnet cannot take every place and keep the person's devices out. A
/// device holds one while it authenticates, and two when it reconnects
/// before its last connection ended.
const MAX_WAITING_PER_CALLER: usize = 4;

/// How often the bridge reads again who its transport lets reach its port
/// ([`Exposure`]): a funnel turned on while it runs closes it within this.
const EXPOSURE_EVERY: Duration = Duration::from_secs(30);

/// How long a device's session goes on with nothing from it, not even a
/// ping (the enclos app pings every 30 s): a phone that changed network
/// or slept rarely says goodbye.
const SILENCE: Duration = Duration::from_secs(75);

/// Refusals the log keeps per caller address and minute; past them, that
/// address's connections are closed unlogged and unexamined.
const REFUSALS_PER_MINUTE: u32 = 10;

/// The longest device name the bridge keeps.
const NAME_CHARS: usize = 64;

/// How long a conversation message waits for the channel of an agent whose
/// runtime is being restarted, before it is answered at all (#376).
const RESTART_WAIT: Duration = Duration::from_secs(15);
/// How often that wait asks the channel again.
const RESTART_POLL: Duration = Duration::from_millis(250);
/// What a device is told when the wait ends and the channel is still away.
pub(super) const RESTARTING: &str =
    "The agent is restarting. Your message is kept and will be sent when it is back.";
/// What a device is told when the sandbox is stopped, or was created and
/// never started.
pub(super) const STOPPED: &str = "The sandbox is stopped — start it and your message goes.";

/// A failure to reach an agent's channel, with what it presumes about the
/// agent (#376).
pub(super) struct Unreachable {
    /// A failure a restart explains (§1).
    pub(super) may_be_restarting: bool,
    /// The text the bridge answered before #376, unchanged.
    pub(super) why: String,
}

impl std::convert::From<String> for Unreachable {
    fn from(why: String) -> Unreachable {
        Unreachable {
            may_be_restarting: false,
            why,
        }
    }
}

impl std::convert::From<PluginError> for Unreachable {
    fn from(e: PluginError) -> Unreachable {
        Unreachable {
            may_be_restarting: e.may_be_restarting(),
            why: e.to_string(),
        }
    }
}

/// Which of the two message paths is waiting (#376).
pub(super) enum Attempt {
    /// A chat message: stored and echoed, then given to the agent.
    Message,
    /// A message with files: not stored yet, only the channel is opened.
    Files,
}

/// What a message path does after its first attempt to reach the agent
/// failed (#376).
pub(super) enum Hold {
    /// The channel answered inside the wait: the message can go now.
    Answered,
    /// The sandbox is stopped, or was created and never started.
    Stopped,
    /// A running sandbox whose channel had answered in this bridge run, and
    /// is still away when the wait ends.
    Restarting,
    /// Anything else: answer with this failure's own text, as before #376.
    /// A retry can fail for a reason of its own — a wrong token, an agent
    /// given up in the app — and that reason is what is said.
    Fallback(String),
}

/// Who is at an address, as the transport says.
type Whois = Arc<dyn Fn(&str) -> Result<Caller, String> + Send + Sync>;

#[cfg(test)]
use served::Served;
pub use served::{AgentSource, AgentWatch};

/// One agent the bridge serves, with what opens its app channel.
#[derive(Clone, PartialEq, Eq)]
pub struct AgentEndpoint {
    /// `<sandbox>/<agent>`.
    pub name: String,
    pub runtime: String,
    pub socket: std::path::PathBuf,
    pub token: String,
}

/// An open plugin connection.
struct Plugin {
    endpoint: Option<AgentEndpoint>,
    capabilities: Vec<Capability>,
    /// Tells this connection from a later one to the same agent.
    generation: u64,
    /// Its writing side, locked apart from the other plugins: a plugin
    /// that does not read holds only those writing to it.
    out: Arc<Mutex<PluginOut>>,
    /// Ends the connection without waiting for `out`, which a write to a
    /// plugin that does not read holds: when the agent is no longer served
    /// as it was opened ([`Hub::serve_agents`]).
    closer: PluginCloser,
}

/// What the bridge writes to a plugin, and what it gave it already.
struct PluginOut {
    writer: PluginWriter,
    /// The pending messages given to it already.
    sent: HashSet<String>,
    files: FileWindow,
}

// A ping must fit behind the files already on the wire, even when the
// plugin is still handling an earlier message from another conversation.
enum FileWindow {
    Unlimited,
    Ready,
    Waiting(String),
}

impl PluginOut {
    fn new(writer: PluginWriter, capabilities: &[Capability]) -> Self {
        Self {
            writer,
            sent: HashSet::new(),
            files: if capabilities.contains(&Capability::Ping) {
                FileWindow::Ready
            } else {
                FileWindow::Unlimited
            },
        }
    }
}

/// The capabilities the bridge knows of: one it does not (`notify`, from
/// an older plugin) is not shown to devices as `unknown`, nor is one that
/// is between the bridge and the plugin alone.
fn known(capabilities: Vec<Capability>) -> Vec<Capability> {
    let files = capabilities.contains(&Capability::IncomingFiles);
    capabilities
        .into_iter()
        .filter(|c| !matches!(c, Capability::Unknown | Capability::Ping))
        .filter(|c| *c != Capability::IncomingImages || files)
        .collect()
}

/// Test-only: what a test runs on each message a session reads, before it
/// is handled ([`Hub`]'s `received`).
#[cfg(test)]
type ReceivedHook = Box<dyn Fn(&FromDevice) + Send>;

/// Test-only: what a test runs right after [`Hub::deliver_host_fitting`] takes
/// its SQLite host+devices snapshot, before recipient selection and enqueue.
#[cfg(test)]
type HostSnapshotHook = Box<dyn Fn() + Send>;

/// Test-only: what a test runs at host-scoped inventory delivery time on a
/// connection's session thread, given `(device_id, generation)`.
#[cfg(test)]
type HostDeliveryHook = Arc<dyn Fn(&str, u64) + Send + Sync>;

/// What every connection shares.
struct Hub {
    transport: Transport,
    whois: Whois,
    store_path: std::path::PathBuf,
    /// Where enclos keeps its state: the engine the bridge opens there
    /// writes the audit log, when a device that forgets this host is
    /// unpaired as `enclos app unpair` does, and applies policy decisions.
    layout: crate::layout::Layout,
    bridge_private: Vec<u8>,
    /// The agents served now: replaced whole when enclos's state changes
    /// ([`Hub::refresh_agents`]), so read through [`Hub::agents`].
    agents: RwLock<Arc<Vec<AgentEndpoint>>>,
    /// Where the agents are read again while the bridge runs; none in
    /// tests that give the hub its agents once.
    watch: Option<AgentWatch>,
    provisioning: Option<Host>,
    provisioning_busy: Mutex<HashSet<String>>,
    host_preview: Mutex<Option<host_update_requests::Held>>,
    /// Test-only: what this machine's part of the host update readiness is
    /// (its build mark, launcher, lookups and services). The update journal
    /// is read either way. `None` in a run.
    #[cfg(test)]
    host_update_platform: Mutex<Option<bool>>,
    /// Runtime updates previewed and running for devices (ADR 0074).
    runtime_updates: Mutex<runtime_updates::RuntimeUpdates>,
    /// Host pause/resume seam (slice A wire).
    pausing: Option<Arc<dyn Pausing>>,
    /// Single-flight guard for pause/resume operations per bridge.
    pausing_busy: AtomicBool,
    /// Connected devices whose `auth.capabilities` declared `pause`,
    /// keyed by device id and connection generation.
    pause_devices: Mutex<HashMap<String, u64>>,
    /// Open plugin connections, by agent.
    plugins: Mutex<HashMap<String, Plugin>>,
    /// The agents whose channel answered in this bridge run, by `sandbox/name`:
    /// a channel that answered and then went away is a runtime being started
    /// again, not one that was never there (#376).
    answered: Mutex<HashSet<String>>,
    /// How long a message waits for the channel of a restarting agent.
    restart_wait: Duration,
    routines: Mutex<routines::RoutineRequests>,
    models: Mutex<models::ModelRequests>,
    deletions: Mutex<HashMap<String, deletions::PendingDelete>>,
    deletion_locks: Mutex<HashMap<String, std::sync::Weak<Mutex<()>>>>,
    deletion_jobs: Mutex<HashSet<(String, String)>>,
    questions: Mutex<questions::QuestionRequests>,
    open_items: Mutex<HashMap<String, u64>>,
    open_item_devices: Mutex<HashSet<String>>,
    /// Resumes of held tasks sent to plugins, and each agent's connection.
    held_tasks: Mutex<held_tasks::HeldTaskRequests>,
    /// Orders held card writes and their outbox enqueues against
    /// `held_tasks.sync.v1` cuts. It also holds the card writes the store
    /// still owes.
    /// Lock hierarchy: `[admission] -> [held_tasks] -> [plugins/agents] -> held_sync_order -> [devices]`.
    held_sync_order: Mutex<held_tasks::HeldSyncOrder>,
    #[cfg(test)]
    held_sync_after_begin: Mutex<Option<HeldSyncAfterBegin>>,
    decision_projection: Mutex<decision_projection::Projection>,
    task_boards: task_boards::TaskBoards,
    /// The last read of what the agents' runtimes recorded of their usage
    /// (issue #366).
    runtime_usage: runtime_usage::RuntimeUsage,
    /// Task details asked of plugins for devices.
    task_details: Mutex<task_details::TaskDetailRequests>,
    /// One lock per agent, held while its plugin connection opens, never
    /// with `plugins`: a plugin slow to answer its `hello` holds up the
    /// callers that need that agent, not the bridge. Made for an agent the
    /// first time it is opened, as agents come and go.
    opening: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Whether a pass of [`Hub::open_plugins`] runs: one at a time.
    opening_all: AtomicBool,
    #[cfg(test)]
    upload_committed: Mutex<Option<Box<dyn Fn() + Send>>>,
    /// The commands each agent's plugin last listed, as devices get them:
    /// kept while the bridge runs, the plugin connected or not, until it
    /// connects again without the `commands` capability.
    commands: Mutex<HashMap<String, Vec<Command>>>,
    /// What each agent not idle is doing, as its plugin last said (ADR
    /// 0068): kept while its plugin is connected.
    activity: Mutex<HashMap<String, (u64, enclos_protocol::task::Activity)>>,
    /// The lock that tells `enclos status` a bridge runs, held while the
    /// hub lives (`store::live_path`).
    _live: Option<crate::file_lock::LockedFile>,
    /// Each group's discussion, while one runs or since the last ended
    /// (ADR 0045); its turns are also in the database.
    groups: Mutex<HashMap<String, Discussion>>,
    /// The `/stop` messages the bridge sent members: the runtime's answer
    /// to one (Hermes: "Stopped") is not the member speaking in the group.
    stops: Mutex<std::collections::HashSet<String>>,
    /// How fast each agent may have its messages stored, kept across its
    /// plugin's connections.
    paces: Mutex<HashMap<String, Pace>>,
    /// The agents whose plugin connection the bridge ended on a message it
    /// could not store: how many times in a row, and when last. The
    /// background pass opens theirs again only after [`reopen_after`].
    unstored: Mutex<HashMap<String, (u32, std::time::Instant)>>,
    generations: AtomicU64,
    /// Connected devices: who they speak for, where to send, and which
    /// connection that is (a phone that reconnects has two for a while).
    devices: Arc<Mutex<HashMap<String, Route>>>,
    /// One pass over what the person is pinged for at a time.
    alerting: Mutex<()>,
    /// Authenticated `(noise_key, device_key, generation)` for each connected
    /// device, kept in lockstep with `devices` under the `devices` lock.
    device_keys: Mutex<HashMap<String, DeviceKeys>>,
    /// Revisions last observed by the cross-process presentation watcher.
    presentation_revisions: Mutex<HashMap<String, (u64, i64)>>,
    /// Connections not yet authenticated.
    waiting: AtomicUsize,
    /// Those of them whose caller's address is known, by address.
    waiting_callers: Mutex<HashMap<String, usize>>,
    /// Why the bridge takes no caller now, when its transport opens its
    /// port to more than the network's named nodes (ADR 0083).
    closed: Mutex<Option<String>>,
    /// Whether the bridge said that the transport's settings cannot be
    /// read, since they last could.
    exposure_unread: AtomicBool,
    /// Refusals logged per caller address in the current minute.
    refusals: Mutex<HashMap<String, (i64, u32)>>,
    /// Artefact walk refusals already written to stderr during this bridge
    /// run, keyed by `(sandbox, file, reason)` with the file's name as the
    /// folder holds it, so repeated walks stay quiet.
    artefact_refusals: artefacts::Refusals,
    /// Test-only stand-in for the sharing rule ADR 0043 (proposed) will
    /// bring: a person here is shown exactly the agents recorded for them,
    /// whatever the bridge serves. `None` in a run.
    #[cfg(test)]
    audience: Mutex<Option<HashMap<String, HashSet<String>>>>,
    /// Test-only: called with each message a device's session reads, after
    /// `receive` and before the message is handled, so a test can change
    /// what the bridge holds in exactly that window. `None` in a run.
    #[cfg(test)]
    received: Mutex<Option<ReceivedHook>>,
    /// Test-only: called right after `Store::host_devices` inside
    /// [`Hub::deliver_host_fitting`], so a test can probe whether the route
    /// registry is already locked before the snapshot. `None` in a run.
    #[cfg(test)]
    after_host_snapshot: Mutex<Option<HostSnapshotHook>>,
    /// Test-only: called in [`send_host_scoped_frame`] right after preparing
    /// the plaintext frame and right before [`Hub::host_delivery_authorized`],
    /// with no hub or SQLite locks held. `None` in a run.
    #[cfg(test)]
    before_host_delivery: Mutex<Option<HostDeliveryHook>>,
    /// Test-only: called in [`send_host_scoped_frame`] right after
    /// `link.send_prepared` succeeds, with no hub or SQLite locks held. `None`
    /// in a run.
    #[cfg(test)]
    after_host_delivery: Mutex<Option<HostDeliveryHook>>,
    silence: Duration,
    /// The key the bridge signs each runtime-approval decision with (ADR
    /// 0060), which the plugin checks; without it the bridge
    /// passes on no runtime-approval decision.
    approval_key: Option<enclos_protocol::decision::DecisionKey>,
    /// Where pushes go (ADR 0065), and the host's name in each;
    /// none in tests that do not ask for it.
    push: Option<(super::push::Pusher, String)>,
}

/// Where a connected device's messages go: the person it speaks for, its
/// session's outbox, and that connection's number.
type Route = (String, Sender<ToDevice>, u64);

/// Authenticated `(noise_key, device_key, generation)` for a connected device.
type DeviceKeys = (Vec<u8>, Vec<u8>, u64);

/// One caller's place among its own waiting connections
/// ([`MAX_WAITING_PER_CALLER`]), given back when dropped.
struct CallerPlace(Arc<Hub>, String);

impl Drop for CallerPlace {
    fn drop(&mut self) {
        let mut callers = self
            .0
            .waiting_callers
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        if let Some(held) = callers.get_mut(&self.1) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                callers.remove(&self.1);
            }
        }
    }
}

/// A place among the connections not yet authenticated, given back when
/// dropped.
struct Waiting(Arc<Hub>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Hub {
    /// The engine over this install, opened for one request. What has the
    /// hub asks here, the one place to change how it is built; a thread or
    /// a type that owns only the layout (the served list, a task board's
    /// dashboard, pausing, provisioning) still opens its own.
    pub(super) fn engine(&self, wait: crate::state::Wait) -> crate::engine::Engine {
        crate::engine::Engine::open(self.layout.clone(), wait)
    }

    /// Looks the runtimes' latest releases up on a thread of its own, as a
    /// lookup may wait on the network, then sends `person`'s devices the
    /// sandboxes again with them (ADR 0074, proposed). Nothing when another
    /// lookup runs already: its list follows.
    fn look_up_releases(self: &Arc<Self>, person: &str) {
        let hub = Arc::clone(self);
        let person = person.to_owned();
        std::thread::spawn(move || {
            let Some(host) = hub.provisioning.as_ref() else {
                return;
            };
            match host.sandboxes_looked_up() {
                Some(Ok(listed)) => {
                    let sandboxes = listed.sandboxes;
                    if let Some(host_person) =
                        hub.deliver_host_fitting(ToDevice::SandboxesList { sandboxes })
                    {
                        hub.log_release_notes(&host_person, &listed.notes);
                    }
                }
                // The device keeps the list it has; the host's log says why.
                Some(Err(why)) => hub.log_release_notes(&person, &[why]),
                // Another lookup runs: its list follows.
                None => {}
            }
        });
    }

    /// What went wrong listing the sandboxes with their runtimes' latest
    /// releases, in the bridge's log, which `enclos app log` shows.
    fn log_release_notes(&self, person: &str, notes: &[String]) {
        let Ok(store) = self.store() else {
            return;
        };
        for note in notes {
            let _ = store.log(None, Some(person), "runtime releases", Some(note));
        }
    }

    fn begin(
        self: &Arc<Self>,
        store: &Store,
        operation: Operation,
        of: MessageId,
        device: &Device,
        person: &str,
    ) -> Result<(), ErrorBody> {
        if self.provisioning.is_none() {
            return Err(ErrorBody {
                of: Some(of),
                code: ErrorCode::NotAllowed,
                message: "only the host's person can manage sandboxes".to_owned(),
            });
        }
        self.host_authority(store, device, person)
            .map_err(|(code, message)| ErrorBody {
                of: Some(of.clone()),
                code,
                message,
            })?;
        let sandbox = operation.sandbox().to_owned();
        let verb = operation.verb().to_owned();
        let mut busy = self
            .provisioning_busy
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        if !busy.insert(sandbox.clone()) {
            return Err(ErrorBody {
                of: Some(of),
                code: ErrorCode::Busy,
                message: format!("an operation is already running in sandbox {sandbox}"),
            });
        }
        drop(busy);
        self.deliver(
            person,
            ToDevice::OperationProgress {
                of: of.clone(),
                operation: verb.clone(),
                sandbox: sandbox.clone(),
                message: operation.progress().to_owned(),
            },
        );
        let hub = Arc::clone(self);
        let by = authority::device_actor(person, &device.id, None);
        let person = person.to_owned();
        let device = device.id.clone();
        std::thread::spawn(move || {
            if let Ok(store) = hub.store() {
                let _ = store.log(
                    Some(&device),
                    Some(&person),
                    &format!("{verb} started"),
                    Some(&sandbox),
                );
            }
            let result = hub
                .provisioning
                .as_ref()
                .expect("provisioning request checked")
                .execute(&operation, &by);
            let failed = result.as_ref().err().cloned();
            let response = match result {
                Ok(Completed::Created) => ToDevice::SandboxCreated {
                    of,
                    sandbox: sandbox.clone(),
                },
                Ok(Completed::Installed {
                    runtime,
                    login,
                    note,
                }) => ToDevice::RuntimeInstalled {
                    of,
                    sandbox: sandbox.clone(),
                    runtime,
                    login,
                    note,
                },
                Err(message) => operation_failed(of, &message),
            };
            // Release before completing: a next request may follow at once.
            hub.provisioning_busy
                .lock()
                .unwrap_or_else(crate::bridge::poisoned)
                .remove(&sandbox);
            hub.deliver(&person, response);
            if let Ok(listed) = hub
                .provisioning
                .as_ref()
                .expect("provisioning request checked")
                .sandboxes()
            {
                let sandboxes = listed.sandboxes;
                if let Some(host_person) =
                    hub.deliver_host_fitting(ToDevice::SandboxesList { sandboxes })
                {
                    hub.log_release_notes(&host_person, &listed.notes);
                }
            }
            if let Ok(store) = hub.store() {
                let _ = store.log(
                    Some(&device),
                    Some(&person),
                    &format!(
                        "{verb} {}",
                        if failed.is_some() {
                            "failed"
                        } else {
                            "completed"
                        }
                    ),
                    // Why, as the phone was told: kept for when no phone
                    // was connected to hear it.
                    Some(&match &failed {
                        Some(why) => format!("{sandbox}: {why}"),
                        None => sandbox.clone(),
                    }),
                );
            }
        });
        Ok(())
    }

    fn with_provisioning(self, host: Host) -> Hub {
        Hub {
            provisioning: Some(host),
            ..self
        }
    }

    fn with_pausing(self, pausing: Arc<dyn Pausing>) -> Hub {
        Hub {
            pausing: Some(pausing),
            ..self
        }
    }

    /// Validates and runs a `pause` or `resume` request off the socket thread.
    ///
    /// Failure order (each answers one correlated `error` and changes nothing):
    /// (a) seam absent → `not_allowed`
    /// (b) `host_authority` → `not_allowed` (rechecked every request)
    /// (c) `sandboxes` present: undeclared `pause.subset`, empty, >64, or invalid name → `bad_message`
    /// (d) single-flight per bridge → `conflict`
    /// (e) unknown sandbox name → `not_found` (checked before calling engine pause/resume)
    /// (f) stale `revision` → `conflict`
    #[allow(clippy::too_many_arguments)]
    fn begin_pause(
        self: &Arc<Self>,
        store: &Store,
        is_resume: bool,
        revision: Option<u64>,
        sandboxes: Option<Vec<String>>,
        pause_subset_declared: bool,
        of: MessageId,
        device: &Device,
        person: &str,
    ) -> Result<(), ErrorBody> {
        // (a) seam absent
        if self.pausing.is_none() {
            return Err(ErrorBody {
                of: Some(of),
                code: ErrorCode::NotAllowed,
                message: "This bridge does not offer pause.".to_owned(),
            });
        }
        // (b) host_authority (person and pairing, rechecked on every request)
        self.host_authority(store, device, person)
            .map_err(|(code, message)| ErrorBody {
                of: Some(of.clone()),
                code,
                message,
            })?;
        // (c) `sandboxes` present validation + `pause.subset` capability guard
        let is_subset = sandboxes.is_some();
        if is_subset && !pause_subset_declared {
            return Err(ErrorBody {
                of: Some(of),
                code: ErrorCode::BadMessage,
                message: "This device did not declare pause.subset.".to_owned(),
            });
        }
        let scope = super::pausing::parse_scope(sandboxes).map_err(|message| ErrorBody {
            of: Some(of.clone()),
            code: ErrorCode::BadMessage,
            message,
        })?;
        // Single-flight per bridge
        if self.pausing_busy.swap(true, Ordering::SeqCst) {
            return Err(ErrorBody {
                of: Some(of),
                code: ErrorCode::Conflict,
                message: "Another pause or resume operation is already running on this host."
                    .to_owned(),
            });
        }
        let hub = Arc::clone(self);
        let by = authority::device_actor(person, &device.id, Some(of.as_str()));
        let person = person.to_owned();
        let device_id = device.id.clone();
        let verb = if is_resume { "resume" } else { "pause" };
        std::thread::spawn(move || {
            struct BusyGuard<'a>(&'a AtomicBool);
            impl Drop for BusyGuard<'_> {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::SeqCst);
                }
            }
            let _guard = BusyGuard(&hub.pausing_busy);
            let Some(pausing) = hub.pausing.as_ref() else {
                hub.deliver_device(
                    &device_id,
                    ToDevice::Error(ErrorBody {
                        of: Some(of),
                        code: ErrorCode::NotAllowed,
                        message: "This bridge does not offer pause.".to_owned(),
                    }),
                );
                return;
            };
            // Pre-check names (d) and revision (e) against current state before
            // invoking pause/resume so a missing name or stale revision refuses
            // the whole request without touching any sandbox. The engine also
            // rechecks both under its state lock.
            match pausing.state() {
                Ok(current) => {
                    if let crate::engine::PauseScope::Names(ref names) = scope {
                        for name in names {
                            if !current.sandboxes.iter().any(|s| s.sandbox == name.as_str()) {
                                hub.deliver_device(
                                    &device_id,
                                    ToDevice::Error(ErrorBody {
                                        of: Some(of),
                                        code: ErrorCode::NotFound,
                                        message: format!(
                                            "no sandbox named `{}` on this host",
                                            name.as_str()
                                        ),
                                    }),
                                );
                                return;
                            }
                        }
                    }
                    if let Some(expected) = revision
                        && expected != current.revision
                    {
                        hub.deliver_device(
                            &device_id,
                            ToDevice::Error(ErrorBody {
                                of: Some(of),
                                code: ErrorCode::Conflict,
                                message: format!(
                                    "pause state changed since revision {expected} (now {})",
                                    current.revision
                                ),
                            }),
                        );
                        return;
                    }
                }
                Err(err) => {
                    hub.deliver_device(
                        &device_id,
                        ToDevice::Error(ErrorBody {
                            of: Some(of),
                            code: err.code(),
                            message: err.message().to_owned(),
                        }),
                    );
                    return;
                }
            }
            if let Ok(store) = hub.store() {
                let _ = store.log(
                    Some(&device_id),
                    Some(&person),
                    &format!("{verb} started"),
                    None,
                );
            }
            let result = if is_resume {
                pausing.resume(&by, scope, revision)
            } else {
                pausing.pause(&by, scope, revision)
            };
            match result {
                Ok(done) => {
                    if let Ok(store) = hub.store() {
                        let _ = store.log(
                            Some(&device_id),
                            Some(&person),
                            &format!("{verb} completed"),
                            None,
                        );
                    }
                    hub.deliver_device(
                        &device_id,
                        ToDevice::PauseResult {
                            of,
                            paused: done.paused,
                            partly: done.partly,
                            revision: done.revision,
                            sandboxes: if is_subset { Some(done.outcomes) } else { None },
                        },
                    );
                    hub.broadcast_pause_state();
                }
                Err(err) => {
                    if let Ok(store) = hub.store() {
                        let _ = store.log(
                            Some(&device_id),
                            Some(&person),
                            &format!("{verb} failed"),
                            Some(err.message()),
                        );
                    }
                    hub.deliver_device(
                        &device_id,
                        ToDevice::Error(ErrorBody {
                            of: Some(of),
                            code: err.code(),
                            message: err.message().to_owned(),
                        }),
                    );
                }
            }
        });
        Ok(())
    }

    /// Returns once `agent` may have one more message stored ([`Pace`]):
    /// at once in a burst, else after a wait, in which its plugin's
    /// connection is not read.
    fn pace(&self, agent: &str) {
        self.pace_as(agent.to_owned(), Pace::new)
    }

    /// [`Hub::pace`] for `agent`'s usage reports, in a bucket of their own
    /// ([`Pace::usage`]), so that they hold up neither its messages nor
    /// each other past a loop's worth.
    fn pace_usage(&self, agent: &str) {
        self.pace_as(format!("usage {agent}"), Pace::usage)
    }

    /// [`Hub::pace`] for what `agent`'s plugin sends besides messages and
    /// usage reports ([`Pace::signals`]): unstored, but queued to devices.
    fn pace_signals(&self, agent: &str) {
        self.pace_as(format!("signals {agent}"), Pace::signals)
    }

    fn pace_as(&self, key: String, make: fn(std::time::Instant) -> Pace) {
        loop {
            let wait = {
                let mut paces = self.paces.lock().unwrap_or_else(crate::bridge::poisoned);
                let now = std::time::Instant::now();
                match paces
                    .entry(key.clone())
                    .or_insert_with(|| make(now))
                    .take(now)
                {
                    Ok(()) => return,
                    Err(wait) => wait,
                }
            };
            std::thread::sleep(wait);
        }
    }

    // Each is one thing the bridge is given at start; tests pass their own
    #[allow(clippy::too_many_arguments)]
    fn new(
        transport: Transport,
        whois: Whois,
        store_path: std::path::PathBuf,
        layout: crate::layout::Layout,
        bridge_private: Vec<u8>,
        agents: Vec<AgentEndpoint>,
        host: Option<String>,
        silence: Duration,
    ) -> Hub {
        // `host`: a person to name the host's person if the database names
        // none yet, as a first pairing would (tests); `serve` names none.
        if let Some(host) = &host
            && let Ok(store) = Store::open(&store_path)
        {
            let _ = store.claim_host(host);
        }
        // What an agent was doing when the bridge last stopped is not known
        // now: each plugin says again when it connects.
        if let Ok(store) = Store::open(&store_path)
            && let Err(e) = store.clear_activity()
        {
            eprintln!("enclos app: cannot clear the agents' activity: {e}");
        }
        // Held while the bridge runs: `enclos status` shows the activity
        // recorded only while a bridge holds it.
        let live = super::store::hold_live(&store_path);
        Hub {
            transport,
            whois,
            store_path,
            layout,
            bridge_private,
            agents: RwLock::new(Arc::new(served::sorted(agents))),
            watch: None,
            provisioning: None,
            provisioning_busy: Mutex::new(HashSet::new()),
            host_preview: Mutex::new(None),
            #[cfg(test)]
            host_update_platform: Mutex::new(None),
            runtime_updates: Mutex::new(Default::default()),
            pausing: None,
            pausing_busy: AtomicBool::new(false),
            pause_devices: Mutex::new(HashMap::new()),
            plugins: Mutex::new(HashMap::new()),
            answered: Mutex::new(HashSet::new()),
            restart_wait: RESTART_WAIT,
            routines: Mutex::new(Default::default()),
            models: Mutex::new(Default::default()),
            deletions: Mutex::new(HashMap::new()),
            deletion_locks: Mutex::new(HashMap::new()),
            deletion_jobs: Mutex::new(HashSet::new()),
            opening: Mutex::new(HashMap::new()),
            opening_all: AtomicBool::new(false),
            #[cfg(test)]
            upload_committed: Mutex::new(None),
            questions: Mutex::new(Default::default()),
            open_items: Mutex::new(HashMap::new()),
            open_item_devices: Mutex::new(HashSet::new()),
            held_tasks: Mutex::new(Default::default()),
            held_sync_order: Mutex::new(Default::default()),
            #[cfg(test)]
            held_sync_after_begin: Mutex::new(None),
            decision_projection: Mutex::new(Default::default()),
            task_boards: task_boards::TaskBoards::default(),
            runtime_usage: Default::default(),
            task_details: Mutex::new(Default::default()),
            commands: Mutex::new(HashMap::new()),
            activity: Mutex::new(HashMap::new()),
            _live: live,
            paces: Mutex::new(HashMap::new()),
            unstored: Mutex::new(HashMap::new()),
            groups: Mutex::new(HashMap::new()),
            stops: Mutex::new(HashSet::new()),
            generations: AtomicU64::new(0),
            devices: Arc::new(Mutex::new(HashMap::new())),
            alerting: Mutex::new(()),
            device_keys: Mutex::new(HashMap::new()),
            presentation_revisions: Mutex::new(HashMap::new()),
            waiting: AtomicUsize::new(0),
            waiting_callers: Mutex::new(HashMap::new()),
            closed: Mutex::new(None),
            exposure_unread: AtomicBool::new(false),
            refusals: Mutex::new(HashMap::new()),
            artefact_refusals: Mutex::new(HashSet::new()),
            #[cfg(test)]
            audience: Mutex::new(None),
            #[cfg(test)]
            received: Mutex::new(None),
            #[cfg(test)]
            after_host_snapshot: Mutex::new(None),
            #[cfg(test)]
            before_host_delivery: Mutex::new(None),
            #[cfg(test)]
            after_host_delivery: Mutex::new(None),
            silence,
            approval_key: None,
            push: None,
        }
    }

    /// The hub, signing runtime-approval decisions with `key`.
    fn with_approval_key(self, key: enclos_protocol::decision::DecisionKey) -> Hub {
        Hub {
            approval_key: Some(key),
            ..self
        }
    }

    /// As this, waiting `wait` for the channel of a restarting agent, so that
    /// a test need not wait the whole [`RESTART_WAIT`] (#376).
    #[cfg(test)]
    fn with_restart_wait(mut self, wait: Duration) -> Hub {
        self.restart_wait = wait;
        self
    }

    /// The runtime of `agent` (`sandbox/agent`) as its sandbox records it;
    /// empty for an agent the bridge does not serve now.
    pub(super) fn runtime_of(&self, agent: &str) -> String {
        self.agents()
            .iter()
            .find(|endpoint| endpoint.name == agent)
            .map(|endpoint| endpoint.runtime.clone())
            .unwrap_or_default()
    }

    /// The agents served now: a snapshot, which a change of enclos's
    /// state replaces rather than alters.
    fn agents(&self) -> Arc<Vec<AgentEndpoint>> {
        Arc::clone(&self.agents.read().unwrap_or_else(crate::bridge::poisoned))
    }

    /// Whether `agent` (`<sandbox>/<agent>`) is served now.
    fn serves(&self, agent: &str) -> bool {
        self.agents().iter().any(|a| a.name == agent)
    }

    /// Serves `more` too, with nothing else of a change of the served
    /// agents ([`Hub::serve_agents`]): a test's fixture.
    #[cfg(test)]
    fn add_served(&self, more: impl IntoIterator<Item = AgentEndpoint>) {
        let mut agents = self.agents.write().unwrap_or_else(crate::bridge::poisoned);
        let mut list = agents.as_ref().clone();
        list.extend(more);
        *agents = Arc::new(served::sorted(list));
    }

    /// Shows `person` exactly `agents` and nothing else: a test's stand-in
    /// for a sharing rule (ADR 0043, proposed). A person with no entry
    /// keeps today's audience: every served agent for the host's person,
    /// none for anyone else.
    #[cfg(test)]
    fn show_to(&self, person: &str, agents: impl IntoIterator<Item = &'static str>) {
        let mut audience = self.audience.lock().unwrap_or_else(crate::bridge::poisoned);
        audience.get_or_insert_with(HashMap::new).insert(
            person.to_owned(),
            agents.into_iter().map(str::to_owned).collect(),
        );
    }

    /// The hub, pushing through `pusher` as host `host`.
    fn with_push(self, pusher: super::push::Pusher, host: String) -> Hub {
        Hub {
            push: Some((pusher, host)),
            ..self
        }
    }

    /// Pushes message `seq` of `conversation`, `text` by `agent`, to each
    /// device of `person` that gave a push token, when none of their
    /// devices is connected (`docs/protocol.md`, Notifications): a
    /// connected one has the message already.
    fn push_if_away(
        &self,
        store: &Store,
        person: &str,
        agent: &str,
        conversation: &str,
        seq: i64,
        text: &str,
    ) {
        let Some((pusher, _)) = &self.push else {
            return;
        };
        if self
            .devices
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .values()
            .any(|(owner, _, _)| owner == person)
        {
            return;
        }
        let preview = serde_json::json!({
            "kind": "message",
            "agent": agent,
            "conversation": conversation,
            "text": super::store::preview_text(text),
        })
        .to_string()
        .into_bytes();
        let devices = match store.devices() {
            Ok(devices) => devices,
            Err(e) => {
                eprintln!("enclos app: no push for {conversation}: cannot read the devices: {e}");
                return;
            }
        };
        for device in devices {
            if device.person != person {
                continue;
            }
            let Some(token) = device.push_token else {
                continue;
            };
            pusher.push(super::push::Job {
                device: device.id,
                person: device.person,
                token,
                push_key: device.push_key,
                seq,
                preview: preview.clone(),
                decision_is_current: None,
            });
        }
    }

    fn store(&self) -> Result<Store, String> {
        Store::open(&self.store_path).map_err(|e| format!("cannot open the bridge's database: {e}"))
    }

    /// Bounded busy timeout for read-only host-identity checks, so an
    /// authorization check never waits for `Store::open`'s 5-second DDL/write
    /// timeout. Callers that rely on `known_host()` (such as broadcasts and
    /// group updates) fail closed rather than retrying if write contention
    /// lasts longer than this bound.
    const HOST_READ_BUSY_TIMEOUT: Duration = Duration::from_millis(200);

    /// The host's person (ADR 0044): named by the first device paired at
    /// the host's terminal, or by `enclos app host` since, and kept in the
    /// bridge's database, never taken from the transport. `Ok(None)` until a
    /// device is paired; `Err` when the database cannot be read.
    pub(super) fn known_host(&self) -> rusqlite::Result<Option<String>> {
        Store::read_host_person_timeout(&self.store_path, Self::HOST_READ_BUSY_TIMEOUT)
    }

    /// Gives each agent's Home to the host's person, made if need be and
    /// taken from anyone else. Nothing while no device has named them: a
    /// Home made meanwhile has no owner, and keeps what comes for it.
    fn ensure_homes(&self, store: &Store) {
        let Ok(Some(host)) = store.host_person() else {
            return;
        };
        for agent in self.agents().iter() {
            if let Ok(true) = store.ensure_home(&agent.name, &host, true) {
                eprintln!(
                    "enclos app: {}'s Home is {host}'s, the host's person",
                    agent.name
                );
            }
        }
    }

    /// Where the bridge keeps the files of messages, by attachment id:
    /// beside its database.
    fn media(&self) -> std::path::PathBuf {
        self.store_path.with_file_name(crate::layout::APP_MEDIA_DIR)
    }

    /// Sends `message` to one connected device by id, if still connected.
    fn deliver_device(&self, device_id: &str, message: ToDevice) {
        let devices = self.devices.lock().unwrap_or_else(crate::bridge::poisoned);
        if let Some((_, sender, _)) = devices.get(device_id) {
            let _ = sender.send(message);
        }
    }

    /// Reads the canonical pause state and broadcasts it to every connected
    /// device that declared `pause`. The host's person gets every sandbox row;
    /// other persons get only the rows covered by the pause. If the state
    /// cannot be read, logs and sends nothing.
    fn broadcast_pause_state(&self) {
        let Some(pausing) = self.pausing.as_ref() else {
            return;
        };
        let view = match pausing.state() {
            Ok(view) => view,
            Err(err) => {
                eprintln!(
                    "enclos app: pause state could not be read: {}",
                    err.message()
                );
                return;
            }
        };
        let host_person = match self.known_host() {
            Ok(host) => host,
            Err(err) => {
                eprintln!(
                    "enclos app: pause state broadcast skipped: cannot read host person: {err}"
                );
                return;
            }
        };
        let host_msg = view.to_device_message(true);
        let other_msg = view.to_device_message(false);
        let host_fits = fits_device(&host_msg);
        let other_fits = fits_device(&other_msg);
        if !host_fits {
            eprintln!(
                "enclos app: pause.state for host person does not fit one device message; skipped"
            );
        }
        if !other_fits {
            eprintln!(
                "enclos app: pause.state for shared person does not fit one device message; skipped"
            );
        }
        let devices = self.devices.lock().unwrap_or_else(crate::bridge::poisoned);
        let pause_devices = self
            .pause_devices
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        for (device_id, (owner, sender, generation)) in devices.iter() {
            if pause_devices.get(device_id) != Some(generation) {
                continue;
            }
            let is_host = host_person.as_deref() == Some(owner.as_str());
            if is_host {
                if host_fits {
                    let _ = sender.send(host_msg.clone());
                }
            } else if other_fits {
                let _ = sender.send(other_msg.clone());
            }
        }
    }

    /// Sends `message` to every connected device of `person`.
    fn deliver(&self, person: &str, message: ToDevice) {
        let devices = self.devices.lock().unwrap_or_else(crate::bridge::poisoned);
        for (owner, sender, _) in devices.values() {
            if owner == person {
                let _ = sender.send(message.clone());
            }
        }
    }

    /// Sends `body` to the currently authorized connected devices of the
    /// then-current host person when it fits one device-leg message; else
    /// none. Fails closed when the store or host authority snapshot cannot be
    /// read. Returns the resolved host person from that same snapshot.
    ///
    /// Enqueue ordering: `self.devices` and `self.device_keys` are locked in
    /// that order (matching connection registration and teardown) BEFORE the
    /// single SQLite statement in [`Store::host_devices`] reads host identity
    /// and all paired devices (including `noise_key` and `device_key`) from
    /// one committed snapshot, and both locks are retained through recipient
    /// selection and enqueue so routes registered after the snapshot do not
    /// receive the earlier refresh.
    ///
    /// Delivery ordering: queuing into a session's outbox is not delivery.
    /// Before writing any queued host-scoped inventory frame (`SandboxesList`)
    /// to the transport, [`send_host_scoped_frame`] re-checks both route
    /// generation/keys and a fresh single-statement SQLite snapshot via
    /// [`Hub::host_delivery_authorized`] immediately before encrypting and
    /// sending the prepared frame, suppressing the frame if host or device
    /// authority or route generation changed before the delivery-time snapshot.
    pub(super) fn deliver_host_fitting(&self, body: ToDevice) -> Option<String> {
        let Ok(store) = self.store() else {
            return None;
        };
        let devices = self.devices.lock().unwrap_or_else(crate::bridge::poisoned);
        let device_keys = self
            .device_keys
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        let Ok(Some((host_person, paired))) = store.host_devices() else {
            return None;
        };
        #[cfg(test)]
        if let Some(hook) = self
            .after_host_snapshot
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .as_ref()
        {
            hook();
        }
        if !agent_names::agent_message_fits(&body).unwrap_or(false) {
            return Some(host_person);
        }
        for (device_id, (owner, sender, generation)) in devices.iter() {
            if owner == &host_person
                && device_keys
                    .get(device_id)
                    .is_some_and(|(noise_key, device_key, key_gen)| {
                        key_gen == generation
                            && paired.iter().any(|d| {
                                d.id == *device_id
                                    && d.person == host_person
                                    && d.noise_key == *noise_key
                                    && d.device_key == *device_key
                            })
                    })
            {
                let _ = sender.send(body.clone());
            }
        }
        Some(host_person)
    }

    /// Rechecks host identity, paired device keys, and active route generation
    /// at actual delivery time, immediately before writing a queued
    /// host-scoped inventory frame to the transport.
    ///
    /// Locks `self.devices` then `self.device_keys` (matching connection
    /// registration, teardown, and [`Hub::deliver_host_fitting`]) before
    /// reading the single-statement SQLite snapshot in
    /// [`Store::host_device_authority`], and releases all locks before socket
    /// I/O so stalled transport never holds a global lock or blocks SQLite
    /// writers. Fails closed on missing generation, store error, or any
    /// mismatch in host person, device person, `noise_key`, `device_key`, or
    /// route generation.
    fn host_delivery_authorized(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        generation: Option<u64>,
    ) -> bool {
        let Some(generation) = generation else {
            return false;
        };
        let devices = self.devices.lock().unwrap_or_else(crate::bridge::poisoned);
        let device_keys = self
            .device_keys
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        let route_matches = devices
            .get(&device.id)
            .is_some_and(|(owner, _, route_gen)| owner == person && *route_gen == generation);
        if !route_matches {
            return false;
        }
        let keys_match =
            device_keys
                .get(&device.id)
                .is_some_and(|(noise_key, device_key, key_gen)| {
                    *key_gen == generation
                        && *noise_key == device.noise_key
                        && *device_key == device.device_key
                });
        if !keys_match {
            return false;
        }
        let Ok((host_person, paired)) = store.host_device_authority(&device.id) else {
            return false;
        };
        host_person.as_deref() == Some(person)
            && paired.is_some_and(|d| {
                d.person == person
                    && d.noise_key == device.noise_key
                    && d.device_key == device.device_key
            })
    }

    /// Sends `message`, which is about `agent`, to the connected devices of
    /// each person who may talk to it (`Hub::may_talk_to`, the rule of
    /// `agents.list` whether the agent is served now or not): an agent's
    /// commands, and their end when it is gone.
    fn deliver_about(&self, agent: &str, message: ToDevice) {
        let devices: Vec<(String, Sender<ToDevice>)> = self
            .devices
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .values()
            .map(|(person, sender, _)| (person.clone(), sender.clone()))
            .collect();
        if devices.is_empty() {
            return;
        }
        let host = match self.known_host() {
            Ok(host) => Some(host),
            Err(err) => {
                eprintln!("enclos app: cannot read host person for {agent} broadcast: {err}");
                None
            }
        };
        for (person, sender) in devices {
            let allowed = match &host {
                Some(host) => self.may_talk_to_with_host(host.as_deref(), &person, agent),
                None => self.audience_allows(&person, agent),
            };
            if allowed {
                let _ = sender.send(message.clone());
            }
        }
    }

    /// What a device asking for the agents is sent: the list, then each
    /// agent's commands as far as the bridge knows them; the others come
    /// once their plugin connects.
    /// The agents' list for `person`, its names in follow-up messages when
    /// they would not fit one, then the commands of each agent shown.
    /// `Ok(Err(why))` when the list cannot be sent at all; `Err` for the
    /// bridge's database failing.
    fn agents_answer(
        &self,
        store: &Store,
        person: &str,
    ) -> Result<Result<Vec<ToDevice>, String>, String> {
        let agents = self.agent_infos(store, person)?;
        let mut answer = match agent_names::agent_inventory_messages(agents) {
            Ok(answer) => answer,
            Err(why) => return Ok(Err(why)),
        };
        let host = store.host_person().map_err(|e| e.to_string())?;
        let commands = self.commands.lock().unwrap_or_else(crate::bridge::poisoned);
        for (agent, commands) in commands.iter() {
            // Only for agents this person is shown
            if self.sees_agent_with_host(host.as_deref(), person, agent) {
                answer.push(ToDevice::Commands {
                    agent: agent.clone(),
                    commands: commands.clone(),
                });
            }
        }
        drop(commands);
        answer.extend(self.activities_for(store, person)?);
        Ok(Ok(answer))
    }

    /// Opens, in the background, the plugin connections that are not open:
    /// the bridge learns each agent's capabilities and commands without
    /// waiting for a first message. One that cannot open is left for later.
    /// While a pass runs, another is not started: a plugin slow to answer
    /// does not gather a thread per request.
    fn open_plugins(self: &Arc<Hub>) {
        if self.opening_all.swap(true, Ordering::SeqCst) {
            return;
        }
        /// Ends the pass, whatever ends its thread.
        struct Done(Arc<Hub>);
        impl Drop for Done {
            fn drop(&mut self) {
                self.0.opening_all.store(false, Ordering::SeqCst);
            }
        }
        let done = Done(Arc::clone(self));
        std::thread::spawn(move || {
            for agent in done.0.agents().iter() {
                let _ = done.0.plugin(&agent.name);
            }
        });
    }

    /// Sends conversation `id`, with its name and how far it was read, to
    /// every connected device of `person`: after either changed.
    fn deliver_conversation(&self, store: &Store, person: &str, id: &str) {
        match store.conversation_info(id) {
            Ok(Some(c)) => {
                if let Some(info) = conversation_info(store, c) {
                    self.deliver(person, ToDevice::Conversation(info));
                }
            }
            Ok(None) => {}
            // The change is stored; the devices learn it at their next sync.
            Err(e) => eprintln!(
                "enclos app: conversation {id} changed, but its metadata could not be read to send it: {e}"
            ),
        }
    }

    /// Brings an archived conversation back to its owner's active Inbox
    /// when a request that waits for the person arrives in it (ADR 0049):
    /// the flag is cleared, and the owner's devices get the metadata.
    /// Whether it was archived.
    pub(super) fn unarchive_for_request(&self, store: &Store, id: &str) -> rusqlite::Result<bool> {
        if !store.unarchive_for_request(id)? {
            return Ok(false);
        }
        if let Some(owner) = store.owner(id)? {
            self.deliver_conversation(store, &owner, id);
        }
        Ok(true)
    }

    /// [`Hub::open_plugin`], with the text the bridge answered before #376.
    fn plugin(self: &Arc<Hub>, agent: &str) -> Result<(), String> {
        self.open_plugin(agent, plugin::HELLO_TIMEOUT)
            .map_err(|failure| failure.why)
    }

    /// The agent's plugin connection, opened if it is not, waiting up to
    /// `wait` for its `hello` and reporting what a failure presumes about the
    /// agent (#376); its reader runs in a thread of its own, storing what the
    /// agent says and passing it on to the conversation's owner.
    pub(super) fn open_plugin(
        self: &Arc<Hub>,
        agent: &str,
        wait: Duration,
    ) -> Result<(), Unreachable> {
        let open = |hub: &Hub| {
            hub.plugins
                .lock()
                .unwrap_or_else(crate::bridge::poisoned)
                .contains_key(agent)
        };
        if open(self) {
            return Ok(());
        }
        let generation = self.generations.fetch_add(1, Ordering::Relaxed);
        let endpoint = self
            .agents()
            .iter()
            .find(|a| a.name == agent)
            .cloned()
            .ok_or_else(|| format!("no agent {agent} with an app channel"))?;
        // One opening at a time for this agent, and none with the map of
        // connections locked: the plugin listens in the sandbox, and may
        // take its time over the `hello`.
        let opening = Arc::clone(
            self.opening
                .lock()
                .unwrap_or_else(crate::bridge::poisoned)
                .entry(agent.to_owned())
                .or_default(),
        );
        let _opening = opening.lock().unwrap_or_else(crate::bridge::poisoned);
        if open(self) {
            return Ok(());
        }
        // The Home the bridge chose for it, which the runtime takes from
        // the `hello` (ADR 0067): none once it was forgotten.
        let home = self
            .store()
            .and_then(|store| store.home_of(agent).map_err(|e| e.to_string()))?
            .ok_or_else(|| {
                format!(
                    "{agent} was forgotten in the app: set up its app channel again with `enclos runtime configure --channel app`"
                )
            })?;
        let (hello, mut reader, mut writer) =
            connect_within(&endpoint.socket, &endpoint.token, &home, wait)?;
        // Changed while it connected: given up before anything is told of
        // this connection. Checked again below, where it counts.
        if !self.agents().contains(&endpoint) {
            writer.shutdown();
            return Err(format!("{agent}'s app channel changed while it was being opened").into());
        }
        if hello.capabilities.contains(&Capability::Approval)
            && let Some((sandbox, _)) = agent.split_once('/')
            && let Ok(name) = sandbox.parse()
            && let Ok(text) = self
                .engine(crate::state::Wait::Background)
                .access_context(&name)
        {
            let _ = writer.send(FromBridge::PolicyContext { text });
        }
        let mut acks = writer.try_clone().map_err(|e| e.to_string())?;
        let closer = writer.closer().map_err(|e| e.to_string())?;
        let routine_connection = self.routine_connected(agent);
        let origin = questions::Origin {
            agent,
            connection: &routine_connection,
        };
        let store = self.store().ok();
        self.question_connected(store.as_ref(), origin, &hello.capabilities);
        self.held_task_connected(
            store.as_ref(),
            agent,
            &routine_connection,
            &hello.capabilities,
        );
        if (hello.capabilities.contains(&Capability::Questions)
            || hello.capabilities.contains(&Capability::RuntimeApprovals))
            && let Some(store) = &store
        {
            self.sync_questions(store, agent, &mut writer)?;
        }
        if let Some(store) = &store
            && let Err(e) = store
                .set_reports_outside(agent, hello.capabilities.contains(&Capability::AgentUsage))
        {
            eprintln!(
                "enclos app: {agent}: whether it reports usage outside the app is not kept: {e}"
            );
        }
        let lists_commands = hello.capabilities.contains(&Capability::Commands);
        let reports_activity = hello.capabilities.contains(&Capability::Activity);
        let reports_tasks = hello.capabilities.contains(&Capability::Tasks);
        {
            let mut plugins = self.plugins.lock().unwrap_or_else(crate::bridge::poisoned);
            if plugins.contains_key(agent) {
                // Opened meanwhile: the plugin takes one bridge connection
                // at a time, and that one is it
                writer.shutdown();
                return Ok(());
            }
            // Checked with `plugins` locked, which a change of the served
            // agents takes after replacing them: either it finds this
            // connection and ends it, or this sees the change.
            if !self.agents().contains(&endpoint) {
                writer.shutdown();
                return Err(
                    format!("{agent}'s app channel changed while it was being opened").into(),
                );
            }
            let out = PluginOut::new(writer, &hello.capabilities);
            plugins.insert(
                agent.to_owned(),
                Plugin {
                    endpoint: Some(endpoint.clone()),
                    capabilities: known(hello.capabilities),
                    generation,
                    out: Arc::new(Mutex::new(out)),
                    closer,
                },
            );
            // It answered in this bridge run: if its channel goes away now,
            // a runtime being started again is what that means (#376). Done
            // while `plugins` is held, so a change of the served agents cannot
            // be undone by this insert.
            self.answered
                .lock()
                .unwrap_or_else(crate::bridge::poisoned)
                .insert(agent.to_owned());
        }
        // A plugin that no longer lists its commands: the ones it listed
        // before are offered no more.
        let dropped = !lists_commands
            && self
                .commands
                .lock()
                .unwrap_or_else(crate::bridge::poisoned)
                .remove(agent)
                .is_some();
        if dropped {
            self.deliver_about(
                agent,
                ToDevice::Commands {
                    agent: agent.to_owned(),
                    commands: Vec::new(),
                },
            );
        }
        // A plugin that no longer reports activity: idle, as far as the
        // bridge can tell.
        if !reports_activity {
            self.set_activity(store.as_ref(), agent, generation, Default::default());
        }
        // Nor its tasks: what the bridge kept of them is dropped.
        if !reports_tasks && let Some(store) = &store {
            self.tasks_unreported(store, agent);
        }
        let hub = Arc::clone(self);
        let agent = agent.to_owned();
        // The plugin puts the files the agent sends in the sandbox home.
        let home = sandbox_home(&endpoint.socket);
        // The reader's own database connection, opened before the reader
        // starts: opening runs the schema, so one opened later could make
        // again a table the database changed meanwhile, and the connection
        // would read the plugin's first messages against a schema newer
        // than this call returned with.
        let reader_store = hub.store();
        std::thread::spawn(move || {
            let store = match reader_store {
                Ok(store) => store,
                Err(e) => return eprintln!("enclos app: {e}"),
            };
            let origin = || questions::Origin {
                agent: &agent,
                connection: &routine_connection,
            };
            loop {
                let message = match reader.receive() {
                    Ok(Some(message)) => message,
                    Ok(None) => break,
                    Err(e) => {
                        eprintln!("enclos app: {agent}: {e}");
                        break;
                    }
                };
                // Messages and usage reports have their own pace below.
                // The rest is not stored, but most of it is queued to the
                // person's devices, whose queues have no bound of their
                // own: past a burst no turn reaches, a plugin in a loop is
                // read at a pace.
                if !matches!(
                    message.body,
                    FromPlugin::MessageOut { .. }
                        | FromPlugin::Usage(_)
                        | FromPlugin::AgentUsage(_)
                ) {
                    hub.pace_signals(&agent);
                }
                match message.body {
                    FromPlugin::RoutineResponse(reply) => {
                        hub.routine_response(&store, &agent, &routine_connection, reply);
                    }
                    FromPlugin::ModelResponse(reply) => {
                        hub.model_response(&store, &agent, generation, reply);
                    }
                    // An error naming one of the bridge's messages: a group
                    // turn sent as that message (a line too long for the
                    // plugin) fails now, not after 15 minutes; a routine
                    // control waiting on it gets its answer.
                    FromPlugin::Error(error) => {
                        if hub.delete_answer(
                            &agent,
                            generation,
                            error.of.as_ref(),
                            Err(error.clone()),
                        ) {
                            continue;
                        }
                        if hub.held_task_error(&store, &agent, &routine_connection, &error) {
                            continue;
                        }
                        if hub.task_detail_error(&store, &agent, &routine_connection, &error) {
                            continue;
                        }
                        if hub.model_error(&store, &agent, generation, &error) {
                            continue;
                        }
                        if let Some(of) = &error.of {
                            match store.attachments_of(of.as_str()) {
                                Ok(files) if !files.is_empty() => {
                                    if let Err(e) = hub.refuse_incoming(
                                        &store,
                                        &agent,
                                        of.as_str(),
                                        "The agent could not accept the files.",
                                    ) {
                                        eprintln!(
                                            "enclos app: incoming refusal could not be stored: {e}"
                                        );
                                    } else if let Err(e) = hub.forward(&store, &agent) {
                                        eprintln!(
                                            "enclos app: {agent}: cannot forward after file refusal: {e}"
                                        );
                                    }
                                }
                                // A text message the plugin did not take
                                // is settled too: left pending, it would go
                                // again on every connection and the person
                                // would never learn of it.
                                Ok(_) => {
                                    let (label, reason) = text_refusal(error.code);
                                    if let Err(e) =
                                        hub.refuse_text(&store, &agent, of.as_str(), label, reason)
                                    {
                                        eprintln!(
                                            "enclos app: text refusal could not be stored: {e}"
                                        );
                                    }
                                }
                                Err(_) => {}
                            }
                        }
                        hub.question_error(&store, origin(), error.clone());
                        if let Some(of) = &error.of {
                            let why = format!(
                                "the member's app channel refused the turn: {}",
                                error.message
                            );
                            hub.fail_turns(&store, &agent, Some(of.as_str()), &why);
                        }
                        hub.routine_error(&store, &agent, &routine_connection, error);
                    }
                    // Every task the runtime holds now, whole: the cards in
                    // the agent's Home follow it (ADR 0066).
                    FromPlugin::HeldTasks { tasks } => {
                        let result = hub.held_tasks_report(&store, &agent, tasks);
                        if let Err((_, why)) = &result {
                            eprintln!("enclos app: {agent}'s held tasks refused: {why}");
                        }
                        held_tasks::acknowledge_report(&mut acks, &message.id, result);
                    }
                    FromPlugin::HeldTaskResumed { of } => {
                        hub.held_task_resumed(&store, &agent, &routine_connection, &of);
                    }
                    FromPlugin::HeldTaskAnswered { .. } => {}
                    FromPlugin::HeldTaskSnapshot(snapshot) => {
                        if !hub.agents().contains(&endpoint) {
                            break;
                        }
                        let result = hub.held_task_snapshot(
                            &store,
                            &agent,
                            &routine_connection,
                            generation,
                            snapshot,
                        );
                        if result.is_ok() && hub.remind_held(&store, &agent).is_err() {
                            eprintln!("enclos app: could not evaluate delayed decision reminders");
                        }
                        held_tasks::acknowledge_report(&mut acks, &message.id, result);
                    }
                    FromPlugin::HeldTaskAttachments(submission) => {
                        let result = hub.held_attachment_report(
                            &store,
                            &agent,
                            &routine_connection,
                            generation,
                            submission,
                        );
                        held_tasks::acknowledge_report(&mut acks, &message.id, result);
                    }
                    FromPlugin::FeatureProgress(snapshot) => {
                        if !hub.agents().contains(&endpoint) {
                            break;
                        }
                        let result = hub.report_feature_progress(&agent, generation, snapshot);
                        held_tasks::acknowledge_report(&mut acks, &message.id, result);
                    }
                    FromPlugin::QuestionAsk {
                        conversation,
                        question,
                    } => {
                        let result = hub.question_ask(
                            &store,
                            origin(),
                            &conversation,
                            &question,
                            &message.id,
                        );
                        questions::acknowledge_ask(&mut acks, &message.id, result);
                    }
                    FromPlugin::QuestionUpdate {
                        question,
                        state,
                        answer,
                        of,
                    } => {
                        let update = questions::Update {
                            question,
                            state,
                            answer,
                            of,
                        };
                        let result = hub.question_update(&store, origin(), update, &message.id);
                        questions::acknowledge_question(&mut acks, &message.id, result);
                    }
                    FromPlugin::MessageOut {
                        suggested_replies,
                        conversation,
                        text,
                        kind,
                        attachments,
                        reply_to,
                        task_event,
                        routine,
                        spoken,
                    } => {
                        // A spoken reply is its audio, one file (ADR 0085,
                        // proposed): anything else would come back after
                        // every `hello`, so it is refused and acknowledged.
                        if spoken
                            && !(!matches!(
                                kind,
                                enclos_protocol::plugin::OutKind::Status
                                    | enclos_protocol::plugin::OutKind::TaskEvent
                            ) && incoming::takes_voice(&hub, &agent)
                                && matches!(&attachments[..], [a] if a.mime.to_ascii_lowercase().starts_with("audio/")))
                        {
                            let _ = acks.send(FromBridge::Error(ErrorBody {
                                of: Some(message.id.clone()),
                                code: ErrorCode::BadMessage,
                                message: "a spoken message.out is the agent's, with one audio attachment, from a plugin that names `voice`"
                                    .to_owned(),
                            }));
                            let _ = acks.ack(&message.id);
                            continue;
                        }
                        match store.deletion_started(conversation.as_str()) {
                            Ok(false) => {}
                            // Its conversation is going: dropped, and
                            // acknowledged so the plugin does not send it again
                            Ok(true) => {
                                let _ = acks.ack(&message.id);
                                continue;
                            }
                            Err(e) => {
                                hub.kept_by_plugin(&agent, &acks, &e.to_string());
                                break;
                            }
                        }
                        // Every runtime may send on its own: past a burst,
                        // at a pace, so that a loop fills neither the
                        // database nor the devices' queues.
                        hub.pace(&agent);
                        // A runtime's task event keeps its task, cleaned
                        // here; one without a usable task is its text alone,
                        // as a `notify` (ADR 0071).
                        let task_event = match (kind, task_event) {
                            (OutKind::TaskEvent, Some(event)) => {
                                let sandbox = agent.split_once('/').map_or("", |(s, _)| s);
                                event
                                    .cleaned(sandbox)
                                    .inspect_err(|e| {
                                        eprintln!("enclos app: {agent}: a task event is kept as its text: {e}")
                                    })
                                    .ok()
                            }
                            (OutKind::TaskEvent, None) => {
                                eprintln!(
                                    "enclos app: {agent}: a task event without a readable task is kept as its text"
                                );
                                None
                            }
                            _ => None,
                        };
                        let kind = match kind {
                            OutKind::Reply => "reply",
                            OutKind::Notify => "notify",
                            OutKind::Status => "status",
                            OutKind::TaskEvent if task_event.is_some() => "task_event",
                            OutKind::TaskEvent => "notify",
                        };
                        // A routine's result names its routine: only a
                        // `notify`, the agent's own, is one.
                        let routine = routine
                            .filter(|_| kind == "notify")
                            .and_then(enclos_protocol::routine::RoutineRef::cleaned);
                        // A group this agent is a member of: its reply may end
                        // its turn, or pass, or come too late to be kept.
                        let member = agent
                            .split_once('/')
                            .map(|(_, n)| n.to_owned())
                            .unwrap_or_default();
                        let group = match group_of(&store, conversation.as_str()) {
                            Ok(group) => group.filter(|(sandbox, handles)| {
                                agent.starts_with(&format!("{sandbox}/"))
                                    && handles.contains(&member)
                            }),
                            // Not "no group": its turn would wait, and the
                            // message would go to Home
                            Err(e) => {
                                hub.kept_by_plugin(&agent, &acks, &e.to_string());
                                break;
                            }
                        };
                        let mut ends_turn = false;
                        if let Some((_, handles)) = &group {
                            match hub.member_said(
                                &store,
                                conversation.as_str(),
                                handles,
                                &member,
                                reply_to.as_ref().map(|r| r.as_str()),
                                &text,
                                !attachments.is_empty(),
                                kind,
                            ) {
                                Some(ends) => ends_turn = ends,
                                None => {
                                    let _ = acks.ack(&message.id);
                                    continue;
                                }
                            }
                        }
                        // A conversation the bridge does not know, or another
                        // agent's: the runtime's home channel as it was, or a
                        // chat gone. It goes to this agent's Home, not nowhere.
                        let conversation = if group.is_some() {
                            Some(conversation)
                        } else {
                            let host = match store.host_person() {
                                Ok(host) => host,
                                Err(e) => {
                                    hub.kept_by_plugin(&agent, &acks, &e.to_string());
                                    break;
                                }
                            };
                            match destination(&store, host.as_deref(), &agent, conversation) {
                                Ok(conversation) => conversation,
                                Err(e) => {
                                    hub.kept_by_plugin(&agent, &acks, &e);
                                    break;
                                }
                            }
                        };
                        let Some(conversation) = conversation else {
                            // Not stored, and acknowledged all the same: sent
                            // again, it would fail again at every connection.
                            let _ = acks.ack(&message.id);
                            continue;
                        };
                        let from = if group.is_some() {
                            From::Member(member.clone())
                        } else {
                            From::Agent
                        };
                        // What answers a turn of a voice conversation is part of
                        // it; what names no turn is the conversation's own.
                        let voice = match &reply_to {
                            Some(of) if group.is_none() => {
                                match store.voice_of(of.as_str(), conversation.as_str()) {
                                    Ok(voice) => voice.map(|voice| voice.answered(kind)),
                                    Err(e) => {
                                        hub.kept_by_plugin(&agent, &acks, &e.to_string());
                                        break;
                                    }
                                }
                            }
                            _ => None,
                        };
                        let whole = ConversationMessage {
                            heard: None,
                            voice,
                            spoken,
                            suggested_replies: if kind == "status" || kind == "task_event" {
                                vec![]
                            } else {
                                suggested_replies
                            },
                            question: None,
                            held_task: None,
                            task_event,
                            routine,
                            conversation: conversation.clone(),
                            agent: agent.clone(),
                            from: "agent".to_owned(),
                            text,
                            kind: kind.to_owned(),
                            time: now(),
                            seq: 0,
                            attachments: Vec::new(),
                        };
                        // Unacknowledged, the plugin sends it again
                        let stored = hub.store_agent_text(
                            &store,
                            &message.id,
                            whole,
                            &attachments,
                            &home,
                            &from,
                        );
                        match &stored {
                            Ok(_) => {
                                let _ = acks.ack(&message.id);
                            }
                            // Sent again, it would be refused again: answered
                            // and acknowledged, and the connection goes on
                            Err(e) if e == NO_ROOM => {
                                eprintln!("enclos app: {agent}: a message is refused: {e}");
                                let _ = acks.send(FromBridge::Error(
                                    enclos_protocol::plugin::ErrorBody {
                                        of: Some(message.id.clone()),
                                        code: enclos_protocol::plugin::ErrorCode::BadMessage,
                                        message: NO_ROOM.into(),
                                    },
                                ));
                                let _ = acks.ack(&message.id);
                            }
                            Err(_) => {}
                        }
                        // The member's reply ended its turn: the next turn
                        // starts. Its position stays at the last message it
                        // was given (a person's message sent while it worked
                        // is still to give it); its own reply is no news to
                        // it (`Store::news_for`). The turn is replied once
                        // the reply is stored (or was already); not stored,
                        // it failed, so the reply the plugin sends again is
                        // kept, as one to a failed turn. The discussion goes
                        // on all the same.
                        if ends_turn {
                            hub.turn_replied(
                                &store,
                                conversation.as_str(),
                                &member,
                                reply_to.as_ref().map(|r| r.as_str()),
                                stored.is_ok(),
                            );
                            hub.advance(&store, conversation.as_str());
                        }
                        // Not stored, so not acknowledged: the connection
                        // ends, and the plugin sends it again within seconds.
                        if let Err(e) = &stored
                            && e != NO_ROOM
                        {
                            hub.kept_by_plugin(&agent, &acks, e);
                            break;
                        }
                    }
                    FromPlugin::Ack { of } => {
                        if hub.delete_answer(&agent, generation, Some(&of), Ok(())) {
                            continue;
                        }
                        let has_files = store
                            .attachments_of(of.as_str())
                            .is_ok_and(|files| !files.is_empty());
                        match store.delivered(of.as_str(), &agent) {
                            Ok(Acked::Delivered) if has_files => {
                                if let Err(e) = hub.forward(&store, &agent) {
                                    eprintln!(
                                        "enclos app: {agent}: cannot forward after file ack: {e}"
                                    );
                                }
                            }
                            Ok(Acked::Delivered | Acked::Nothing) => {}
                            Ok(Acked::NotItsOwn) => {
                                let why = format!(
                                    "{agent}'s plugin acknowledged message {}, not one of its own",
                                    of.as_str()
                                );
                                eprintln!("enclos app: {why}");
                                if let Err(e) = store.log(None, None, "refused", Some(&why)) {
                                    eprintln!("enclos app: cannot log that: {e}");
                                }
                            }
                            Err(e) => eprintln!("enclos app: {agent}: cannot record an ack: {e}"),
                        }
                    }
                    // What the runtime heard in a spoken turn's voice clip
                    // (ADR 0085, proposed): kept once, for a spoken message
                    // of this agent's own, and passed on; anything else is
                    // dropped. Not acknowledged.
                    FromPlugin::MessageHeard { of, text } => {
                        hub.pace_signals(&agent);
                        let text: String = text
                            .trim()
                            .chars()
                            .take(enclos_protocol::device::MAX_HEARD_CHARS)
                            .collect();
                        let to = agent.split_once('/').unwrap_or_default();
                        if text.is_empty() || enclos_protocol::visible::has_hidden(&text, true) {
                            eprintln!(
                                "enclos app: {agent}: what it heard is not text to show: dropped"
                            );
                        } else {
                            match store.set_heard(of.as_str(), to, &text) {
                                Ok(Some((conversation, seq))) => {
                                    if let (Ok(Some(owner)), Ok(conversation)) = (
                                        store.owner(&conversation),
                                        ConversationId::new(conversation),
                                    ) {
                                        hub.deliver(
                                            &owner,
                                            ToDevice::MessageHeard {
                                                conversation,
                                                seq,
                                                text,
                                            },
                                        );
                                    }
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    eprintln!("enclos app: {agent}: what it heard is not kept: {e}")
                                }
                            }
                        }
                    }
                    FromPlugin::Typing { conversation, on } => {
                        // Only in this agent's own conversations
                        if let Ok(Some((sandbox, with, owner))) =
                            store.conversation_of(conversation.as_str())
                            && format!("{sandbox}/{with}") == agent
                        {
                            hub.deliver(&owner, ToDevice::Typing { conversation, on });
                        }
                    }
                    // The runtime's name for one of this agent's own
                    // conversations: kept unless the person named it, cut
                    // and cleaned in `Store::name` (`conversation_title`).
                    FromPlugin::Title {
                        conversation,
                        title,
                    } => {
                        let id = conversation.as_str();
                        let mine = matches!(
                            store.conversation_info(id),
                            Ok(Some(c)) if format!("{}/{}", c.sandbox, c.agent) == agent
                        );
                        if mine
                            && let Ok(true) = store.name(id, &title, BY_AGENT)
                            && let Ok(Some(owner)) = store.owner(id)
                        {
                            hub.deliver_conversation(&store, &owner, id);
                        }
                    }
                    // The commands a person may type to the agent: kept,
                    // and passed on to every device.
                    FromPlugin::Commands { commands } => {
                        let commands = commands_for_devices(commands);
                        hub.commands
                            .lock()
                            .unwrap_or_else(crate::bridge::poisoned)
                            .insert(agent.clone(), commands.clone());
                        hub.deliver_about(
                            &agent,
                            ToDevice::Commands {
                                agent: agent.clone(),
                                commands,
                            },
                        );
                    }
                    FromPlugin::ApprovalRequest {
                        conversation,
                        access,
                        action,
                        reply,
                    } => {
                        // The endpoint, not the plugin's text, names its sandbox and agent.
                        let id = conversation.as_str();
                        let result = if approvals::speaks_in(&store, &agent, id) {
                            hub.request_access(&store, &agent, Some(id), access, &action)
                                .inspect_err(|e| {
                                    eprintln!("enclos app: {agent}'s policy request: {e}")
                                })
                        } else {
                            Err("A policy request must name a conversation of this agent.".into())
                        };
                        if reply {
                            use enclos_protocol::plugin::ApprovalOutcome;
                            let outcome = match result {
                                Ok(()) => ApprovalOutcome::Pending,
                                Err(reason) => ApprovalOutcome::Rejected {
                                    reason: enclos_protocol::visible::stripped(&reason, false)
                                        .chars()
                                        .take(512)
                                        .collect(),
                                },
                            };
                            let _ = acks.send(FromBridge::ApprovalResult {
                                of: message.id.clone(),
                                outcome,
                            });
                        } else if let Err(reason) = result {
                            let _ =
                                acks.send(FromBridge::Error(enclos_protocol::plugin::ErrorBody {
                                    of: Some(message.id.clone()),
                                    code: enclos_protocol::plugin::ErrorCode::NotAllowed,
                                    message: reason,
                                }));
                        }
                        // The receipt retires the durable outbox entry independently of intake.
                        let _ = acks.send(FromBridge::Ack { of: message.id });
                    }
                    // A tool the agent runs, for one of its own conversations.
                    FromPlugin::Tool(step) => {
                        if let Some((owner, step)) = tool_step(&store, &agent, step) {
                            hub.deliver(&owner, ToDevice::Tool(step));
                        }
                    }
                    // What the agent is doing: kept while it is connected,
                    // passed on live (ADR 0068).
                    FromPlugin::Activity(activity) if reports_activity => {
                        let activity = activity
                            .cleaned(now(), |c| approvals::speaks_in(&store, &agent, c.as_str()));
                        hub.set_activity(Some(&store), &agent, generation, activity);
                    }
                    // Its tasks: kept, for the host's person. Refused, the
                    // plugin is told why and the task acknowledged; not
                    // stored, the connection ends and the plugin's next
                    // `tasks` list brings it again.
                    FromPlugin::TaskUpdate { task } if reports_tasks => {
                        let result = hub.task_reported(&store, &agent, task);
                        if !answer_tasks(&hub, &agent, &mut acks, message.id, result) {
                            break;
                        }
                    }
                    FromPlugin::Tasks { tasks } if reports_tasks => {
                        let result = hub.tasks_reported(&store, &agent, tasks);
                        if !answer_tasks(&hub, &agent, &mut acks, message.id, result) {
                            break;
                        }
                    }
                    // A task's detail, which a device asked for: to it alone.
                    FromPlugin::TaskDetail { of, detail } => {
                        hub.task_detail_answered(&store, &agent, &routine_connection, &of, detail);
                    }
                    FromPlugin::AgentUsage(call) => {
                        hub.pace_usage(&agent);
                        let at = crate::bridge::store::now();
                        let calls = call.calls.min(MAX_CALLS);
                        let model = one_line(call.model.as_deref(), MAX_MODEL_CHARS);
                        let model_provider =
                            one_line(call.model_provider.as_deref(), MAX_MODEL_PROVIDER_CHARS);
                        let served = crate::bridge::store::Served {
                            model: model.as_deref(),
                            model_provider: model_provider.as_deref(),
                        };
                        // Under the connection's agent, by the hour, model
                        // and model provider; where the plugin says the
                        // calls came from is not kept.
                        if let Err(e) = store.add_agent_usage_by(
                            &agent,
                            at,
                            served,
                            calls,
                            call.tokens.bounded(),
                        ) {
                            eprintln!("enclos app: {agent}: usage not kept: {e}");
                        }
                    }
                    FromPlugin::Usage(call) => {
                        // Past a burst, at a pace of their own (Pace::usage).
                        hub.pace_usage(&agent);
                        match call_usage(&store, &agent, call, crate::bridge::store::now()) {
                            Ok(Some((owner, update))) => {
                                hub.deliver(&owner, ToDevice::Usage(update));
                            }
                            Ok(None) => {}
                            Err(e) => eprintln!("enclos app: {agent}: usage not kept: {e}"),
                        }
                    }
                    _ => {}
                }
            }
            hub.delete_disconnected(&agent, generation);
            hub.question_disconnected(&store, origin());
            hub.routine_disconnected(&store, &agent, &routine_connection);
            hub.model_disconnected(&store, &agent, generation);
            hub.held_task_disconnected(&store, &agent, &routine_connection);
            hub.task_details_disconnected(&store, &agent, &routine_connection);
            // Closed: the next message to this agent opens it again. A group
            // turn it was running gets no reply on this connection.
            let mut plugins = hub.plugins.lock().unwrap_or_else(crate::bridge::poisoned);
            let current = plugins.get(&agent).map(|p| p.generation) == Some(generation);
            if current {
                plugins.remove(&agent);
            }
            drop(plugins);
            // No plugin left to say the agent stopped: what this connection
            // reported ends with it, however it closed.
            hub.end_activity(Some(&store), &agent, generation);
            // Not when a newer connection is the agent's: the turn running
            // may be one sent on it
            if current {
                hub.fail_turns(&store, &agent, None, "the member's app channel closed");
            }
        });
        Ok(())
    }

    /// Stores an agent's text, in as many messages as the device leg needs
    /// (`docs/protocol.md`, Framing), and passes them on to the
    /// conversation's owner. A text stored already is not stored again.
    fn store_agent_text(
        &self,
        store: &Store,
        id: &MessageId,
        whole: ConversationMessage,
        attachments: &[OutAttachment],
        home: &Path,
        from: &From,
    ) -> Result<Option<i64>, String> {
        let mut pieces = pieces(id, &measured(&whole, attachments))?;
        // A task event is one line: what does not fit one message of its
        // text is left out, rather than repeat the line.
        if whole.task_event.is_some() && pieces.len() > 1 {
            eprintln!(
                "enclos app: {}: a task event's text is cut to its first message ({} left out)",
                whole.agent,
                pieces.len() - 1
            );
            pieces.truncate(1);
        }
        let conversation = whole.conversation.as_str();
        // Sent again (its `ack` lost, or the bridge stopped before it): its
        // files were stored with it, and the plugin's copies, if the bridge
        // stopped before removing them, are removed now.
        if store.has_message(id.as_str()).map_err(|e| e.to_string())? {
            release_attachments(home, attachments);
            return Ok(None);
        }
        // Its files copied first, into the bridge's `.incoming` folder,
        // then recorded with the message in one transaction, then moved
        // into its media folder, and only then removed from the plugin's
        // folder. A message the bridge cannot store, its database or its
        // own copy failing, is not acknowledged: the plugin sends it again,
        // with its files still there. Only a file the sandbox made unusable
        // (`NotTaken::Refused`) is left out of a stored message.
        let media = self.media();
        let taken = take_attachments(home, &media, &whole.agent, conversation, attachments)?;
        let stored: Vec<StoredAttachment> = taken.iter().map(|t| t.stored.clone()).collect();
        let seqs = match store.add_agent_pieces(
            &pieces,
            conversation,
            from,
            &whole.kind,
            &stored,
            &whole.suggested_replies,
            whole.task_event.as_ref(),
            whole.routine.as_ref(),
            whole.voice.as_ref(),
            whole.spoken,
        ) {
            Ok(Some(seqs)) => seqs,
            // Stored meanwhile, with copies of its own: the plugin's are
            // no longer needed either.
            Ok(None) => {
                for t in &taken {
                    t.discard();
                    t.release();
                }
                return Ok(None);
            }
            Err(e) => {
                for t in &taken {
                    t.discard();
                }
                return Err(e.to_string());
            }
        };
        for t in &taken {
            // One not moved stays in `.incoming`, recorded: moved when the
            // bridge starts again (`sweep_incoming`).
            if let Err(e) = t.keep(&media) {
                eprintln!(
                    "enclos app: {}: a file stays in .incoming: {e}",
                    whole.agent
                );
            }
            t.release();
        }
        // Marked as it is stored, and only with its audio kept: without it, a
        // spoken reply is shown as the message it also is.
        let spoken = whole.spoken && !stored.is_empty();
        let last = seqs.last().copied();
        let mut files: Vec<Attachment> = stored.into_iter().map(attachment_info).collect();
        if let Some(owner) = store.owner(conversation).map_err(|e| e.to_string())? {
            // A runtime's `status` line is a quiet line about itself, which an
            // agent can also write: it waits for the next sync, unannounced.
            // So does its task event, a line about a task (ADR 0071).
            if let Some(last) = last
                && whole.kind != "status"
                && whole.kind != "task_event"
                // A spoken reply's audio alone says nothing to push
                && !(whole.spoken && whole.text.is_empty())
                // Nor is a summary news: the person said and heard it all
                && !whole.voice.as_ref().is_some_and(|voice| voice.summary)
            {
                self.push_if_away(store, &owner, &whole.agent, conversation, last, &whole.text);
            }
            for ((_, text), seq) in pieces.into_iter().zip(seqs) {
                self.deliver(
                    &owner,
                    ToDevice::Message(ConversationMessage {
                        text,
                        seq,
                        suggested_replies: if Some(seq) == last {
                            whole.suggested_replies.clone()
                        } else {
                            vec![]
                        },
                        // The piece that carries the audio
                        spoken: spoken && !files.is_empty(),
                        attachments: std::mem::take(&mut files),
                        ..whole.clone()
                    }),
                );
            }
        }
        Ok(last)
    }

    /// Safe terminal text is chosen here, never copied from a plugin exception.
    fn refuse_incoming(
        &self,
        store: &Store,
        agent: &str,
        id: &str,
        reason: &str,
    ) -> Result<(), String> {
        if let Some((device, operation)) = store
            .refuse_incoming(id, agent, reason)
            .map_err(|e| e.to_string())?
        {
            let devices = self.devices.lock().unwrap_or_else(crate::bridge::poisoned);
            if let Some((_, sender, _)) = devices.get(&device) {
                let of = MessageId::new(operation).map_err(|e| e.to_string())?;
                let _ = sender.send(operation_failed(of, reason));
            }
        }
        Ok(())
    }

    /// Tells a device which stored message the spoken one it sent became
    /// (`message.stored`; ADR 0085, proposed), so that it knows its own
    /// turn from another device's: nothing in a `message` names its sender's
    /// device. `origin` is the device and the id it sent, as stored.
    pub(super) fn tell_stored(&self, store: &Store, origin: &str) -> Result<(), String> {
        let Some((device, of)) = origin.split_once('/') else {
            return Ok(());
        };
        if let Some((conversation, seq)) = store.spoken_from(origin).map_err(|e| e.to_string())?
            && let (Ok(of), Ok(conversation)) =
                (MessageId::new(of), ConversationId::new(conversation))
        {
            self.deliver_device(
                device,
                ToDevice::MessageStored {
                    of,
                    conversation,
                    seq,
                },
            );
        }
        Ok(())
    }

    /// Settles a stored spoken turn `agent`'s plugin takes no more, and
    /// tells the device it came from: a voice clip as a message with files
    /// that failed, with its notice in the conversation; spoken words as
    /// the refusal a new one would get.
    fn refuse_spoken(&self, store: &Store, agent: &str, id: &str) -> Result<(), String> {
        if !store
            .attachments_of(id)
            .map_err(|e| e.to_string())?
            .is_empty()
        {
            return self.refuse_incoming(store, agent, id, incoming::NO_VOICE);
        }
        if let Some((device, operation)) = store
            .refuse_spoken_words(id, agent)
            .map_err(|e| e.to_string())?
        {
            let devices = self.devices.lock().unwrap_or_else(crate::bridge::poisoned);
            if let Some((_, sender, _)) = devices.get(&device) {
                let _ = sender.send(ToDevice::Error(ErrorBody {
                    of: Some(MessageId::new(operation).map_err(|e| e.to_string())?),
                    code: ErrorCode::Unsupported,
                    message: incoming::NO_VOICE.to_owned(),
                }));
            }
        }
        Ok(())
    }

    /// Settles a person's text message the agent's plugin answered with an
    /// error, and tells the device that sent it if it is connected; the
    /// notice reaches devices with the conversation's history. The reason is
    /// the bridge's own words, as for files.
    fn refuse_text(
        self: &Arc<Hub>,
        store: &Store,
        agent: &str,
        id: &str,
        label: &str,
        reason: &str,
    ) -> Result<(), String> {
        let Some((device, operation)) = store
            .refuse_text(id, agent, label, reason)
            .map_err(|e| e.to_string())?
        else {
            return Ok(());
        };
        {
            let devices = self.devices.lock().unwrap_or_else(crate::bridge::poisoned);
            if let Some((_, sender, _)) = devices.get(&device) {
                let of = MessageId::new(operation).map_err(|e| e.to_string())?;
                let _ = sender.send(operation_failed(of, &format!("{label}. {reason}")));
            }
        }
        let _ = store.log(
            None,
            None,
            "message refused by the agent's channel",
            Some(agent),
        );
        Ok(())
    }

    /// Gives `agent`'s plugin the messages still pending for it, opening
    /// its connection if it is not open, each with the id it was stored
    /// with: the plugin drops one it has had already.
    fn forward(self: &Arc<Hub>, store: &Store, agent: &str) -> Result<(), String> {
        self.forward_within(store, agent, plugin::HELLO_TIMEOUT)
            .map_err(|failure| failure.why)
    }

    fn forward_within(
        self: &Arc<Hub>,
        store: &Store,
        agent: &str,
        wait: Duration,
    ) -> Result<(), Unreachable> {
        let (sandbox, name) = agent
            .split_once('/')
            .ok_or_else(|| format!("no agent {agent}"))?;
        let pending = store.pending(sandbox, name).map_err(|e| e.to_string())?;
        if pending.is_empty() {
            return Ok(());
        }
        self.open_plugin(agent, wait)?;
        // The plugins lock is let go before writing: a write waits for the
        // plugin to read, up to the plugin leg's write timeout
        let (out, generation, takes_files, takes_images, takes_voice) = {
            let plugins = self.plugins.lock().unwrap_or_else(crate::bridge::poisoned);
            let Some(plugin) = plugins.get(agent) else {
                return Err(format!("{agent}'s app channel closed").into());
            };
            (
                Arc::clone(&plugin.out),
                plugin.generation,
                plugin.capabilities.contains(&Capability::IncomingFiles),
                plugin.capabilities.contains(&Capability::IncomingImages),
                plugin.capabilities.contains(&Capability::Voice),
            )
        };
        let host = store.host_person().map_err(|e| e.to_string())?;
        let mut plugin = out.lock().unwrap_or_else(crate::bridge::poisoned);
        // The pending list predates the output lock. Another forward may
        // have sent a file since then. Check its durable settlement under
        // the lock, so neither a stale list nor an unrelated ack frees it.
        if let FileWindow::Waiting(id) = &plugin.files
            && !store.is_pending(id).map_err(|e| e.to_string())?
        {
            plugin.files = FileWindow::Ready;
        }
        let mut blocked = HashSet::new();
        for message in pending {
            if blocked.contains(&message.conversation) {
                continue;
            }
            if store
                .deletion_started(&message.conversation)
                .map_err(|e| e.to_string())?
            {
                continue;
            }
            if plugin.sent.contains(&message.id) {
                if !store
                    .attachments_of(&message.id)
                    .map_err(|e| e.to_string())?
                    .is_empty()
                {
                    blocked.insert(message.conversation.clone());
                }
                continue;
            }
            // A spoken turn goes only to a plugin that takes one (ADR 0085,
            // proposed). Stored for one that no longer does (its runtime
            // came back without speech), it is refused and settled: waiting
            // would hold every later message of its conversation behind it.
            if message.spoken && !takes_voice {
                self.refuse_spoken(store, agent, &message.id)?;
                eprintln!(
                    "enclos app: {agent}: a spoken turn is refused: its app channel takes none now"
                );
                continue;
            }
            // A message with files goes whole, to a plugin that takes them,
            // or waits: never as its text alone (ADR 0076, proposed).
            let files = match incoming::stored_files(self, store, &message.id) {
                Ok(files)
                    if files.is_empty()
                        || message.spoken
                        || (takes_files
                            && (takes_images
                                || !files.iter().any(|(f, _)| f.mime.starts_with("image/")))) =>
                {
                    files
                }
                Ok(_) => {
                    blocked.insert(message.conversation.clone());
                    eprintln!(
                        "enclos app: {agent}: a message with files waits for an app channel that takes them"
                    );
                    continue;
                }
                Err(e) => {
                    self.refuse_incoming(
                        store,
                        agent,
                        &message.id,
                        "The stored files are unavailable.",
                    )?;
                    eprintln!("enclos app: {agent}: a message's files cannot be sent: {e}");
                    continue;
                }
            };
            if !files.is_empty() {
                blocked.insert(message.conversation.clone());
                if matches!(plugin.files, FileWindow::Waiting(_)) {
                    continue;
                }
            }
            let from_host = host.as_deref() == Some(message.person.as_str());
            // A message with files is never signed: the signature covers its
            // text, not its files, so it would vouch for bytes it never saw
            // (ADR 0077).
            // Nor is a spoken turn: its words are to be answered as speech
            // heard inside the sandbox would be (ADR 0085, proposed).
            let spoken = message.spoken;
            let signed = if files.is_empty() && !spoken {
                self.host_signature(store, agent, &message, from_host)
            } else {
                None
            };
            let body = FromBridge::MessageIn {
                files: files.iter().map(|(file, _)| file.clone()).collect(),
                conversation: ConversationId::new(message.conversation)
                    .map_err(|e| e.to_string())?,
                // Whether the person is the host's. Not signed, so it grants
                // nothing: runtime approvals are decided with the app's
                // buttons, whose decisions the bridge signs (ADR 0060).
                host: Some(from_host),
                person: Person::new(message.person).map_err(|e| e.to_string())?,
                text: message.text,
                signed,
                spoken,
            };
            let id = MessageId::new(message.id.clone()).map_err(|e| e.to_string())?;
            let sending_files = !files.is_empty();
            if let Err(e) = incoming::send_with_files(&mut plugin.writer, &id, body, files) {
                // Ended: the next try opens a new one
                plugin.writer.shutdown();
                drop(plugin);
                let mut plugins = self.plugins.lock().unwrap_or_else(crate::bridge::poisoned);
                if plugins.get(agent).map(|p| p.generation) == Some(generation) {
                    plugins.remove(agent);
                }
                return Err(e.into());
            }
            if sending_files && matches!(plugin.files, FileWindow::Ready) {
                plugin.files = FileWindow::Waiting(message.id.clone());
            }
            plugin.sent.insert(message.id);
        }
        Ok(())
    }

    /// Whether a message that could not reach its agent is a restart to wait
    /// through, a stopped sandbox, or neither (#376). Only a connection-level
    /// failure of a served agent whose channel answered in this bridge run,
    /// with `Running` recorded for its sandbox, counts as a restart: a record
    /// that cannot be read, an unknown sandbox, or a lock that does not come
    /// free, falls back to what the bridge answered before. Nothing here
    /// writes, and nothing here probes the sandbox.
    pub(super) fn hold_for_restart(
        self: &Arc<Hub>,
        store: &Store,
        agent: &str,
        failure: &Unreachable,
        attempt: Attempt,
    ) -> Hold {
        use crate::model::sandbox::SandboxState;
        // The budget starts at the failed attempt itself, not after the read
        // that follows it: the state read and every retry start inside the
        // same 15 s (§4, A9). It bounds when a retry starts, not what that
        // retry waits on: it can hold the per-agent `opening` lock, the
        // plugin's write lock, or a write of `WRITE_TIMEOUT` (10 s), none of
        // which is capped by what is left, so under contention the answer can
        // come later. `docs/protocol.md` says so plainly.
        let deadline = Instant::now() + self.restart_wait;
        if !failure.may_be_restarting {
            return Hold::Fallback(failure.why.clone());
        }
        let Some((sandbox, _)) = agent.split_once('/') else {
            return Hold::Fallback(failure.why.clone());
        };
        let Ok(name) = sandbox.parse() else {
            return Hold::Fallback(failure.why.clone());
        };
        // Read before `answered` is asked: a stopped or created sandbox is
        // said so whether or not its channel ever answered (A3, A4), and only
        // this read tells. A channel that never answered pays the read and
        // then answers without waiting (A5).
        let state = match self
            .engine(crate::state::Wait::Command)
            .sandbox_state(&name)
        {
            Ok(state) => state,
            Err(_) => return Hold::Fallback(failure.why.clone()),
        };
        match state {
            SandboxState::Stopped | SandboxState::Created => Hold::Stopped,
            SandboxState::Running => {
                // The guard is released here, before a retry takes the plugin
                // locks: `open_plugin` inserts into this set while it holds
                // `plugins`, so the two are never taken the other way round.
                let answered = self
                    .answered
                    .lock()
                    .unwrap_or_else(crate::bridge::poisoned)
                    .contains(agent);
                if !answered {
                    return Hold::Fallback(failure.why.clone());
                }
                while deadline > Instant::now() {
                    let left = deadline.saturating_duration_since(Instant::now());
                    let tried = match &attempt {
                        Attempt::Message => {
                            self.forward_within(store, agent, left.min(plugin::HELLO_TIMEOUT))
                        }
                        Attempt::Files => self.open_plugin(agent, left.min(plugin::HELLO_TIMEOUT)),
                    };
                    match tried {
                        Ok(()) => return Hold::Answered,
                        // A restart does not explain this failure, so the
                        // retry is not called one and its own text is said at
                        // once (§3a).
                        Err(failed) if !failed.may_be_restarting => {
                            return Hold::Fallback(failed.why);
                        }
                        Err(_) => {}
                    }
                    let sleep = deadline.saturating_duration_since(Instant::now());
                    std::thread::sleep(sleep.min(RESTART_POLL));
                }
                Hold::Restarting
            }
            SandboxState::Failed { .. } => Hold::Fallback(failure.why.clone()),
        }
    }

    /// The bridge's signature of `message` as it now goes to `agent`'s
    /// plugin (ADR 0077): only for the host's person's message in
    /// a direct conversation, which a device sent and the person wrote
    /// (not a held task's answer, whose text the bridge composes around
    /// the agent's own words), and only when the bridge holds its signing
    /// key. Signed as it is sent, so that a message
    /// waiting for its plugin is fresh when it arrives. A conversation whose
    /// members cannot be read is not known to be direct: its message goes
    /// unsigned, as any other person's, rather than not at all.
    fn host_signature(
        &self,
        store: &Store,
        agent: &str,
        message: &super::store::Pending,
        from_host: bool,
    ) -> Option<enclos_protocol::decision::SignedDecision> {
        let key = self.approval_key.as_ref()?;
        let direct = store
            .members(&message.conversation)
            .is_ok_and(|members| members.is_empty());
        // A text the bridge composed quotes what the agent wrote (a held
        // task's title and question): signing it would give the agent's
        // words the person's authority.
        if !from_host || !direct || message.composed {
            return None;
        }
        let statement = enclos_protocol::decision::HostMessage {
            agent,
            conversation: &message.conversation,
            id: &message.id,
            person: &message.person,
            text: &message.text,
        };
        Some(key.sign_message(&statement, now()))
    }
}

/// `message`'s text in pieces that each fit on the device leg, with the id
/// to store each with: `id` for the first, a new one for each other.
pub fn pieces(
    id: &MessageId,
    message: &ConversationMessage,
) -> Result<Vec<(String, String)>, String> {
    // Every piece carries the rest of the message: when that alone leaves
    // no room, no split fits, and the text would go one character a piece.
    let bare = ToDevice::Message(ConversationMessage {
        text: "x".to_owned(),
        seq: i64::MAX,
        ..message.clone()
    });
    if !fits_device(&bare) {
        return Err(NO_ROOM.to_owned());
    }
    split_text(message)
        .into_iter()
        .enumerate()
        .map(|(n, text)| {
            let piece_id = match n {
                0 => id.as_str().to_owned(),
                _ => new_id().map_err(|e| e.to_string())?,
            };
            Ok((piece_id, text))
        })
        .collect()
}

/// Why [`pieces`] refuses a message: its other fields leave no room for
/// text in a device message. The plugin is told (`bad_message`), and the
/// message acknowledged, so it is not sent again at every connection.
const NO_ROOM: &str = "the message's details leave no room for its text in a device message";

/// Whether `body` fits one device-leg message once sealed, with an id as
/// long as [`new_id`] makes.
pub(super) fn fits_device(body: &ToDevice) -> bool {
    let id = MessageId::new("f".repeat(36)).expect("a valid id");
    encode_line(&Envelope::new(id, body.clone())).len() <= MAX_DEVICE_MESSAGE
}

/// Says on stderr and in the bridge's log (`enclos app log`) that the
/// bridge passed over `what`, at a sync or after it, whose frame `body` is
/// too large for a device: the device never gets it. A last resort: what
/// the bridge stores and imports is kept within bounds before.
fn log_too_large(store: &Store, device: &str, person: &str, what: &str, body: &ToDevice) {
    let size = encode_line(&Envelope::new(
        MessageId::new("f".repeat(36)).expect("a valid id"),
        body.clone(),
    ))
    .len();
    let why = format!("{what} is {size} bytes, too large for a device: not sent");
    eprintln!("enclos app: to {person}'s device: {why}");
    if let Err(e) = store.log(Some(device), Some(person), "skipped", Some(&why)) {
        eprintln!("enclos app: cannot log that: {e}");
    }
}

/// Stored message `m` as a sync sends it, with its files' details.
pub(super) fn message_frame(store: &Store, m: super::store::Message) -> Result<ToDevice, String> {
    let agent = message_agent(store, &m.conversation, &m.from);
    let attachments = store
        .attachments_of(&m.id)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(attachment_info)
        .collect();
    Ok(ToDevice::Message(ConversationMessage {
        heard: m.heard,
        voice: m.voice,
        spoken: m.spoken,
        suggested_replies: m.suggested_replies,
        question: m.question,
        held_task: m.held_task,
        task_event: m.task_event,
        routine: m.routine,
        conversation: ConversationId::new(m.conversation).map_err(|e| e.to_string())?,
        agent,
        from: match m.from {
            From::Agent | From::Member(_) => "agent".to_owned(),
            From::Person(p) => p,
        },
        text: m.text,
        kind: m.kind,
        // When it was said, not when it is synced.
        time: m.at,
        seq: m.seq,
        attachments,
    }))
}

/// Conversation `id`'s details as a sync sends them, if it has any.
pub(super) fn conversation_frame(store: &Store, id: &str) -> Result<Option<ToDevice>, String> {
    Ok(store
        .conversation_info(id)
        .map_err(|e| e.to_string())?
        .and_then(|c| conversation_info(store, c))
        .map(ToDevice::Conversation))
}

/// An agent's message as its first piece carries it, to measure: with the
/// details of the files the bridge will take, as it will store them.
fn measured(whole: &ConversationMessage, attachments: &[OutAttachment]) -> ConversationMessage {
    ConversationMessage {
        attachments: attachments
            .iter()
            .take(MAX_ATTACHMENTS)
            .map(|a| {
                let (mime, name) = stored_details(a);
                Attachment {
                    id: "f".repeat(36),
                    mime,
                    name,
                    size: a.size,
                }
            })
            .collect(),
        ..whole.clone()
    }
}

/// The longest tool label passed on, in characters, before its hidden
/// characters are written out.
const MAX_TOOL_LABEL_CHARS: usize = 120;
/// The longest tool name passed on, in characters, likewise.
const MAX_TOOL_NAME_CHARS: usize = 64;
/// The longest call id passed on, in characters.
const MAX_TOOL_CALL_CHARS: usize = 128;

/// Answers a plugin's `task.update` or `tasks`: acknowledged once stored,
/// and when refused after an `error` saying why. `false` when the bridge's
/// database failed: not acknowledged, and the connection ends.
fn answer_tasks(
    hub: &Hub,
    agent: &str,
    acks: &mut PluginWriter,
    id: MessageId,
    result: Result<(), tasks::TaskRefusal>,
) -> bool {
    match result {
        Ok(()) => {
            let _ = acks.send(FromBridge::Ack { of: id });
            true
        }
        Err(tasks::TaskRefusal::Bad(why)) => {
            eprintln!("enclos app: {agent}: a task is refused: {why}");
            let _ = acks.send(FromBridge::Error(enclos_protocol::plugin::ErrorBody {
                of: Some(id.clone()),
                code: enclos_protocol::plugin::ErrorCode::BadMessage,
                message: why,
            }));
            let _ = acks.send(FromBridge::Ack { of: id });
            true
        }
        Err(tasks::TaskRefusal::Store(why)) => {
            hub.kept_by_plugin(agent, acks, &why);
            false
        }
    }
}

/// A tool step from `agent`'s plugin as the bridge passes it on, with the
/// person to send it to: `None` unless its conversation is one of `agent`'s
/// own. The plugin's cuts run in the sandbox, so the bridge makes its own:
/// each field on one line and short, so the step fits one Noise message,
/// and the label and name with their hidden characters written out
/// ([`enclos_protocol::visible::revealed`]), so what the person reads is
/// what ran.
fn tool_step(store: &Store, agent: &str, step: ToolStep) -> Option<(String, ToolStep)> {
    let c = store.conversation_info(step.conversation.as_str()).ok()??;
    if format!("{}/{}", c.sandbox, c.agent) != agent {
        return None;
    }
    let owner = store.owner(step.conversation.as_str()).ok()??;
    let cut = |text: &str, max: usize| -> String {
        let words: Vec<&str> = text.split_whitespace().collect();
        words.join(" ").chars().take(max).collect()
    };
    let shown = |text: &str, max: usize| enclos_protocol::visible::revealed(&cut(text, max));
    Some((
        owner,
        ToolStep {
            call: cut(&step.call, MAX_TOOL_CALL_CHARS),
            name: shown(&step.name, MAX_TOOL_NAME_CHARS),
            label: step
                .label
                .as_deref()
                .map(|l| shown(l, MAX_TOOL_LABEL_CHARS)),
            ..step
        },
    ))
}

/// A plugin's report of a model call in a conversation of `agent`, added to
/// the conversation's total, and the update for the person to send it to:
/// `None` unless the conversation is one of `agent`'s own or a group it is
/// a member of. The model's name
/// comes from the sandbox, so the bridge cuts it to one short line, its
/// hidden characters written out, as it does a tool's name; and a report
/// of more calls than one message may sum counts as that many.
fn call_usage(
    store: &Store,
    agent: &str,
    call: CallUsage,
    at: i64,
) -> rusqlite::Result<Option<(String, UsageUpdate)>> {
    let id = call.conversation.as_str();
    let Some(c) = store.conversation_info(id)? else {
        return Ok(None);
    };
    // The conversation's own agent, or, in a group, the member speaking:
    // each member's calls are its own (`usage_hours.agent`).
    let member = if format!("{}/{}", c.sandbox, c.agent) == agent {
        c.agent.clone()
    } else {
        match store
            .members(id)?
            .into_iter()
            .find(|(m, _)| format!("{}/{m}", c.sandbox) == agent)
        {
            Some((m, _)) => m,
            None => return Ok(None),
        }
    };
    let Some(owner) = store.owner(id)? else {
        return Ok(None);
    };
    let calls = call.calls.min(MAX_CALLS);
    let tokens = call.tokens.bounded();
    let model = one_line(call.model.as_deref(), MAX_MODEL_CHARS);
    let model_provider = one_line(call.model_provider.as_deref(), MAX_MODEL_PROVIDER_CHARS);
    let served = crate::bridge::store::Served {
        model: model.as_deref(),
        model_provider: model_provider.as_deref(),
    };
    let total = store.add_usage_by(id, &member, at, served, calls, tokens)?;
    Ok(Some((
        owner,
        UsageUpdate {
            call: CallUsage {
                model,
                model_provider,
                calls,
                tokens,
                ..call
            },
            total,
        },
    )))
}

/// A name a plugin reported, such as a model's: on one line, its runs of
/// blanks made one space, cut to `most` characters, its hidden characters
/// written out; none when it is blank.
fn one_line(text: Option<&str>, most: usize) -> Option<String> {
    let words: Vec<&str> = text?.split_whitespace().collect();
    let cut: String = words.join(" ").chars().take(most).collect();
    (!cut.is_empty()).then(|| enclos_protocol::visible::revealed(&cut))
}

/// The most characters of a sandbox's or an agent's name a device may ask
/// a usage window of: longer than any enclos makes.
const MAX_SCOPE_CHARS: usize = 128;

/// Why the user's price list was not read, when that is news for the log:
/// the first time, and again when the reason changes, not at each of the
/// usage windows a device asks for every few minutes. Reading it again
/// clears what was said.
fn prices_refusal_to_log(read: &crate::pricing::OverrideRead) -> Option<String> {
    static LAST: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    refusal_news(&LAST, read)
}

/// [`prices_refusal_to_log`], with what was said last in `last`.
fn refusal_news(
    last: &std::sync::Mutex<Option<String>>,
    read: &crate::pricing::OverrideRead,
) -> Option<String> {
    let now = match read {
        crate::pricing::OverrideRead::Refused(why) => Some(why.clone()),
        _ => None,
    };
    let mut last = last.lock().unwrap_or_else(|e| e.into_inner());
    if *last == now {
        return None;
    }
    *last = now.clone();
    now
}

/// Serves on `127.0.0.1:port` until the process ends: the agents `watch`
/// read first, then as it reads them again.
#[allow(clippy::too_many_arguments)]
pub fn serve(
    transport: Transport,
    listener: TcpListener,
    store_path: std::path::PathBuf,
    layout: crate::layout::Layout,
    bridge_private: Vec<u8>,
    approval_key: enclos_protocol::decision::DecisionKey,
    watch: AgentWatch,
    provisioning: Host,
    pausing: Arc<dyn Pausing>,
    push: Push,
) -> std::io::Result<()> {
    let port = listener.local_addr()?.port();
    if let Ok(store) = Store::open(&store_path)
        && let Ok(None) = store.host_person()
    {
        eprintln!(
            "enclos app: no device is paired yet: the first one paired with `enclos app pair` names the host's person, whose each agent's Home is"
        );
    }
    let pusher = super::push::Pusher::start(
        Box::new(super::push::Fcm::new(push.key)),
        push.host.clone(),
        store_path.clone(),
    );
    let hub = Arc::new(
        Hub::new(
            transport,
            Arc::new(move |address: &str| transport.whois(address)),
            store_path,
            layout,
            bridge_private,
            Vec::new(),
            None,
            SILENCE,
        )
        .with_approval_key(approval_key)
        .with_agent_watch(watch)
        .with_provisioning(provisioning)
        .with_pausing(pausing)
        .with_push(pusher, push.host),
    );
    // Before the first caller, then while the bridge runs: the transport's
    // settings change without the bridge being told.
    hub.note_exposure(transport.exposure(port));
    {
        let hub = Arc::clone(&hub);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(EXPOSURE_EVERY);
                hub.note_exposure(transport.exposure(port));
            }
        });
    }
    serve_on(listener, hub, RETRY);
    Ok(())
}

/// How the bridge pushes (ADR 0065): the file of the key it
/// sends with, read whenever it changes, and the host's name, which each
/// push carries and its preview is bound to.
pub struct Push {
    pub key: PathBuf,
    pub host: String,
}

/// Tries every `retry` to give agents the messages pending for them, and
/// serves `listener`'s connections; returns once the listener fails.
fn serve_on(listener: TcpListener, hub: Arc<Hub>, retry: Duration) {
    // Files copied for a message the bridge was storing when it stopped,
    // before any plugin connection copies more.
    if let Ok(store) = hub.store() {
        sweep_incoming(&store, &hub.media());
    }
    // Before an agent's channel or a phone can change what is open.
    if let Ok(store) = hub.store()
        && let Err(e) = hub.resume_alerts(&store)
    {
        eprintln!("enclos app: the pings under way cannot be read: {e}");
    }
    // With push off there is nobody to ping.
    if hub.push.is_some() {
        let hub = Arc::clone(&hub);
        std::thread::spawn(move || {
            std::thread::sleep(needs_you::SETTLE);
            loop {
                // As the agents' reading below: said, and the next one tried.
                let pass = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if let Ok(store) = hub.store() {
                        hub.alert_everyone(&store);
                    }
                }));
                if pass.is_err() {
                    eprintln!(
                        "enclos app: looking for what to ping about failed; it is tried again"
                    );
                }
                std::thread::sleep(needs_you::EVERY);
            }
        });
    }
    // Which channels answer already: a runtime restarting before the first
    // message is still a restart, and a channel that never answered in this
    // run is not (#376).
    hub.open_plugins();
    let retrying = Arc::clone(&hub);
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(retry);
            retrying.task_boards.sweep();
            let Ok(store) = retrying.store() else {
                continue;
            };
            for (sandbox, agent) in store.agents_with_pending().unwrap_or_default() {
                // Still unreachable: the next round tries again
                let _ = retrying.forward(&store, &format!("{sandbox}/{agent}"));
            }
        }
    });
    // Agents given or losing an app channel, or a new token (issue #303):
    // on a thread of their own, as a secret store that does not answer may
    // hold a reading up for long.
    {
        let hub = Arc::clone(&hub);
        std::thread::spawn(move || {
            loop {
                // A reading that panics is said, and the next one is tried:
                // the bridge would otherwise stop following its agents.
                let pass =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hub.refresh_agents()));
                if pass.is_err() {
                    eprintln!("enclos app: reading the agents again failed; it is tried again");
                }
                std::thread::sleep(served::LOOK_EVERY);
            }
        });
    }
    // Routine requests the runtime leaves unanswered end after a while.
    {
        let hub = Arc::clone(&hub);
        std::thread::spawn(move || hub.expire_routines_forever());
    }
    // Each agent's Home, the host's person's, before anything is sent to it.
    if let Ok(store) = hub.store() {
        hub.ensure_homes(&store);
    }
    // Turns left running when the bridge stopped: failed, and their
    // discussions ended (ADR 0045).
    if let Ok(store) = hub.store() {
        hub.restarted(&store);
    }
    {
        let hub = Arc::clone(&hub);
        std::thread::spawn(move || {
            let Ok(store) = hub.store() else { return };
            loop {
                std::thread::sleep(Duration::from_secs(30));
                hub.expire_turns(&store);
            }
        });
    }
    if let Ok(store) = hub.store() {
        let _ = store.recover_approvals();
        let _ = hub.dismiss_probe_requests(&store);
    }
    {
        let hub = Arc::clone(&hub);
        std::thread::spawn(move || {
            loop {
                if let Ok(store) = hub.store() {
                    if let Err(e) = hub.collect_refusals(&store) {
                        eprintln!("enclos app approvals: {e}");
                    }
                    if let Err(e) = hub.broadcast_presentation_changes(&store) {
                        eprintln!("enclos app presentation: {e}");
                    }
                }
                // A policy restart closes the plugin sockets. Reopen them so cron
                // work, too, gets fresh policy knowledge without a phone reconnect.
                for agent in hub.agents().iter() {
                    if hub.may_reopen(&agent.name) {
                        let _ = hub.plugin(&agent.name);
                    }
                }
                std::thread::sleep(Duration::from_secs(3));
            }
        });
    }
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if hub
            .closed
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .is_some()
        {
            // Open to callers the transport does not name: closed, as the
            // stream drops, the pairing page and the boards included
            continue;
        }
        if hub.waiting.fetch_add(1, Ordering::Relaxed) >= MAX_WAITING {
            // Too many callers mid-handshake: closed, as the stream drops
            hub.waiting.fetch_sub(1, Ordering::Relaxed);
            continue;
        }
        let waiting = Waiting(Arc::clone(&hub));
        let hub = Arc::clone(&hub);
        std::thread::spawn(move || {
            // The first-message deadline runs from connecting, the pairing
            // page's request included: a caller that sends it a byte at a
            // time is shut at it too, and gives its place back.
            let deadline = std::time::Instant::now() + HANDSHAKE;
            let first_message_due = match close_at(&stream, deadline) {
                Ok(guard) => guard,
                Err(e) => return eprintln!("enclos app: {e}"),
            };
            // The pairing page, for a browser; anything else is a device's
            // WebSocket. A caller that sends nothing gives up the thread.
            if stream
                .set_read_timeout(Some(Duration::from_secs(30)))
                .is_err()
            {
                return;
            }
            if super::page::requested(&stream) {
                let _ = super::page::serve(stream);
                return;
            }
            if task_boards::requested(&stream) {
                hub.serve_task_board(stream, waiting, first_message_due);
                return;
            }
            match connection(&hub, stream, waiting, deadline, first_message_due) {
                // The device hung up, or went away (a phone that locks, sleeps
                // or changes network rarely says goodbye): how connections
                // end, not an error. `enclos app log` has who, when and how.
                Err(e)
                    if e == CLOSED || e == GONE || e == SILENT || e == STALLED || e == UNPAIRED => {
                }
                Err(e) => eprintln!("enclos app: a connection ended: {e}"),
                Ok(()) => {}
            }
        });
    }
}

/// The device closed the connection.
const CLOSED: &str = "closed";
/// The device went away without closing it: reset, or just gone.
const GONE: &str = "went away without closing the connection";
/// The device was unpaired while it was connected.
const UNPAIRED: &str = "unpaired";
/// Nothing came from the device, not even a ping, for [`SILENCE`].
const SILENT: &str = "silent for too long";
/// A write to the device made no progress for [`WRITE_WAIT`]: it stopped
/// reading.
const STALLED: &str = "took nothing the bridge sent for too long";
/// The caller sent no first message within [`HANDSHAKE`].
const TOO_SLOW: &str = "no first message in time";

/// What a person reads when the agent's plugin answered their text message
/// with an error: the notice's label and its reason. A refusal says the
/// message was not delivered. Any other code says only that it was not
/// confirmed, since the runtime may have it: OpenClaw's plugin answers so
/// when a turn it started failed. Never the plugin's own text.
fn text_refusal(code: ErrorCode) -> (&'static str, &'static str) {
    match code {
        ErrorCode::NotAllowed | ErrorCode::Unsupported | ErrorCode::Conflict => {
            ("Not delivered", "The agent's runtime refused it.")
        }
        _ => (
            "Not confirmed",
            "The agent's runtime did not confirm it took this message. If no answer comes, send it again.",
        ),
    }
}

/// The answer to provisioning operation `of` that failed, in the engine's
/// or the installer's words, cut so it fits one device-leg message: an
/// installer's message is read from up to 64 KiB of its output, and one
/// that could not be sealed would end the device's connection.
fn operation_failed(of: MessageId, message: &str) -> ToDevice {
    ToDevice::Error(ErrorBody {
        of: Some(of),
        code: ErrorCode::OperationFailed,
        message: plain(
            message,
            2_000,
            "the operation failed; check the sandbox on the host",
        ),
    })
}

/// Why reading or writing a device's connection failed: [`GONE`] when the
/// device is simply no longer there, else the error itself.
fn ended(e: tungstenite::Error) -> String {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
    use tungstenite::error::ProtocolError::ResetWithoutClosingHandshake;
    match e {
        tungstenite::Error::Protocol(ResetWithoutClosingHandshake)
        | tungstenite::Error::ConnectionClosed
        | tungstenite::Error::AlreadyClosed => GONE.to_owned(),
        tungstenite::Error::Io(io)
            if matches!(
                io.kind(),
                ConnectionReset | BrokenPipe | ConnectionAborted | UnexpectedEof
            ) =>
        {
            GONE.to_owned()
        }
        e => e.to_string(),
    }
}

/// Why [`Link::receive`] gave no message: one to answer, after which the
/// connection goes on, or the end of the connection.
#[derive(Debug)]
enum Unread {
    /// A message the bridge cannot use (`docs/protocol.md`, Messages): not
    /// JSON, of an unknown `type`, a field missing or wrong, or in a text
    /// frame. The caller sends this answer and reads on: one bad message
    /// never ends the connection.
    Refused(ErrorBody),
    /// The connection ended: the device closed it or went away, a frame did
    /// not decrypt, or it spoke a `v` this bridge does not (answered
    /// `version` here, before closing).
    Ended(String),
}

/// `body` as a device gets it: a task event, to a device that does not
/// draw them (`task_events`) or kept without its task, is the runtime's text
/// as a `notify`, as before task events (ADR 0071).
pub(super) fn for_device(body: ToDevice, task_events: bool) -> ToDevice {
    match body {
        ToDevice::Message(mut m) => {
            let drawn = task_events && m.kind == "task_event" && m.task_event.is_some();
            if !drawn {
                if m.kind == "task_event" {
                    m.kind = "notify".to_owned();
                }
                m.task_event = None;
            }
            ToDevice::Message(m)
        }
        body => body,
    }
}

/// What a device's connection is once the handshake is done.
struct Link {
    socket: WebSocket<TcpStream>,
    session: Session,
    /// When the device last sent anything, a ping included.
    heard: std::time::Instant,
    /// Negotiated on this authenticated connection alone.
    scoped_approvals: bool,
    /// Whether the device draws task events (`task_events` in its `auth`);
    /// one that does not gets each as a `notify`, its text alone.
    task_events: bool,
    /// Whether the device declared `pause` in its `auth` (receives `pause.state`).
    pause_state: bool,
    /// Whether the device declared `pause.subset` in its `auth`.
    pause_subset: bool,
    /// Whether this authenticated host session negotiated `held_tasks.sync.v1`.
    held_tasks_sync: bool,
    held_task_attachments: bool,
    /// Whether this connection's `authenticated` announced
    /// `host.update.verified_preview.v1`, which a device's declaration alone
    /// does not bring. It stays so until the device connects again; who may
    /// ask and whether the host is ready are checked at each request.
    verified_preview: bool,
}

impl Link {
    fn supports_question(&self, question: &enclos_protocol::question::QuestionDefinition) -> bool {
        self.scoped_approvals
            || question
                .approval
                .as_ref()
                .is_none_or(|a| a.scopes.is_none())
    }

    fn send(&mut self, body: ToDevice) -> Result<(), String> {
        let mut body = for_device(body, self.task_events);
        if !self.held_task_attachments {
            held_attachments::legacy_frame(&mut body);
        }
        let id = MessageId::new(new_id().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let plain = encode_line(&Envelope::new(id, body));
        self.send_prepared(&plain)
    }

    fn send_prepared(&mut self, plain: &[u8]) -> Result<(), String> {
        let sealed = self.session.encrypt(plain).map_err(|e| e.to_string())?;
        self.socket
            .send(Message::Binary(sealed.into()))
            .map_err(|e| match e {
                tungstenite::Error::Io(io)
                    if matches!(
                        io.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    STALLED.to_owned()
                }
                e => ended(e),
            })
    }

    /// The next message, `None` while nothing came in time.
    fn receive(&mut self) -> Result<Option<Envelope<FromDevice>>, Unread> {
        let read = self.socket.read();
        if read.is_ok() {
            self.heard = std::time::Instant::now();
        }
        match read {
            Ok(Message::Binary(bytes)) => {
                let plain = self
                    .session
                    .decrypt(&bytes)
                    .map_err(|e| Unread::Ended(e.to_string()))?;
                match decode_from_device(&plain) {
                    Ok(message) => Ok(Some(message)),
                    Err(DecodeError::Version { id, v }) => {
                        let _ = self.send(ToDevice::Error(ErrorBody {
                            of: id.and_then(|id| MessageId::new(id).ok()),
                            code: ErrorCode::Version,
                            message: "this bridge speaks version 1".to_owned(),
                        }));
                        let _ = self.socket.close(None);
                        let _ = self.socket.flush();
                        Err(Unread::Ended(format!("version {v} is not spoken here")))
                    }
                    Err(e) => Err(Unread::Refused(unusable(e))),
                }
            }
            Ok(Message::Close(_)) => Err(Unread::Ended(CLOSED.to_owned())),
            // One message per binary frame (`docs/protocol.md`, Messages)
            Ok(Message::Text(_)) => Err(Unread::Refused(ErrorBody {
                of: None,
                code: ErrorCode::BadMessage,
                message: "a message comes in a binary frame".to_owned(),
            })),
            // Pings and pongs, which tungstenite answers itself
            Ok(_) => Ok(None),
            Err(tungstenite::Error::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(Unread::Ended(ended(e))),
        }
    }
}

/// The answer to a message whose `field` does not hold what it must, such as
/// base64 that does not decode.
fn bad_field(of: &MessageId, e: impl std::fmt::Display) -> ErrorBody {
    ErrorBody {
        of: Some(of.clone()),
        code: ErrorCode::BadMessage,
        message: plain(&e.to_string(), 200, "bad message"),
    }
}

/// The answer to a message the bridge cannot use, other than one of a `v`
/// it does not speak: `unknown_type` or `bad_message`, naming the message
/// when its id could be read.
fn unusable(e: DecodeError) -> ErrorBody {
    let (id, code) = match &e {
        DecodeError::UnknownType { id, .. } => (id.clone(), ErrorCode::UnknownType),
        DecodeError::Bad { id, .. } | DecodeError::Version { id, .. } => {
            (id.clone(), ErrorCode::BadMessage)
        }
        DecodeError::NotJson(_) | DecodeError::TooBig => (None, ErrorCode::BadMessage),
    };
    ErrorBody {
        of: id.and_then(|id| MessageId::new(id).ok()),
        code,
        message: plain(&e.to_string(), 200, "bad message"),
    }
}

/// The next binary message, before `deadline`.
fn binary(
    socket: &mut WebSocket<TcpStream>,
    deadline: std::time::Instant,
) -> Result<Vec<u8>, String> {
    loop {
        if std::time::Instant::now() > deadline {
            return Err(TOO_SLOW.to_owned());
        }
        match socket.read() {
            Ok(Message::Binary(bytes)) => return Ok(bytes.to_vec()),
            Ok(Message::Close(_)) => return Err(CLOSED.to_owned()),
            Ok(_) => {}
            Err(tungstenite::Error::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(past(deadline, ended(e))),
        }
    }
}

/// `why` a connection ended, or [`TOO_SLOW`] when it went away ([`GONE`])
/// once `deadline` had passed: a connection [`close_at`] shut ends as one
/// that went away, which this names for what it is. Any other reason, an
/// undecryptable frame say, is kept.
fn past(deadline: std::time::Instant, why: String) -> String {
    if why == GONE && std::time::Instant::now() > deadline {
        TOO_SLOW.to_owned()
    } else {
        why
    }
}

/// Shuts `stream` down at `deadline` unless the guard it returns is dropped
/// first. A read timeout cannot hold a deadline alone: tungstenite reads a
/// frame to its end, so a caller that sends a byte every few seconds would
/// keep one read going, and its place among the [`MAX_WAITING`], for days.
fn close_at(stream: &TcpStream, deadline: std::time::Instant) -> Result<Sender<()>, String> {
    let watched = stream
        .try_clone()
        .map_err(|e| format!("cannot watch the connection's first-message deadline: {e}"))?;
    let (guard, dropped) = channel::<()>();
    std::thread::Builder::new()
        .name("enclos-app-deadline".to_owned())
        .spawn(move || {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if dropped.recv_timeout(left) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                match watched.shutdown(std::net::Shutdown::Both) {
                    // Gone already: nothing to shut
                    Err(e) if e.kind() == std::io::ErrorKind::NotConnected => {}
                    Err(e) => eprintln!("enclos app: a connection past its deadline: {e}"),
                    Ok(()) => {}
                }
            }
        })
        .map_err(|e| format!("cannot watch the connection's first-message deadline: {e}"))?;
    Ok(guard)
}

impl Hub {
    /// Whether a refusal of a caller at `address` is still logged this
    /// minute; past [`REFUSALS_PER_MINUTE`], its connections are closed
    /// without a line in the log or a question to the transport.
    fn may_refuse_aloud(&self, address: &str) -> bool {
        let minute = now() / 60;
        let mut refusals = self.refusals.lock().unwrap_or_else(crate::bridge::poisoned);
        if refusals.len() > 1024 {
            refusals.retain(|_, (m, _)| *m == minute);
        }
        let (m, count) = refusals.entry(address.to_owned()).or_insert((minute, 0));
        if *m != minute {
            *m = minute;
            *count = 0;
        }
        *count += 1;
        *count <= REFUSALS_PER_MINUTE
    }

    /// Takes in what the transport's settings say of the bridge's port, and
    /// says so when it changes what the bridge does. Settings that cannot
    /// be read change nothing: a bridge closed stays closed, and one open
    /// stays behind the transport's own answer about each caller.
    fn note_exposure(&self, exposure: Exposure) {
        if let Exposure::Unknown(why) = &exposure {
            if !self.exposure_unread.swap(true, Ordering::Relaxed) {
                eprintln!(
                    "enclos app: cannot check how {} serves the bridge's port: {why}",
                    self.transport
                );
            }
            return;
        }
        self.exposure_unread.store(false, Ordering::Relaxed);
        let why = exposure.closes();
        let mut closed = self.closed.lock().unwrap_or_else(crate::bridge::poisoned);
        if *closed == why {
            return;
        }
        match &why {
            Some(why) => eprintln!(
                "enclos app: closed to every caller until this changes: {why}. The bridge looks again every {} s.",
                EXPOSURE_EVERY.as_secs()
            ),
            None => eprintln!("enclos app: open to devices again"),
        }
        *closed = why;
    }

    /// A place among the waiting callers at `address`, unless it holds
    /// [`MAX_WAITING_PER_CALLER`] already.
    fn caller_place(self: &Arc<Hub>, address: &str) -> Option<CallerPlace> {
        let mut callers = self
            .waiting_callers
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        let held = callers.entry(address.to_owned()).or_insert(0);
        if *held >= MAX_WAITING_PER_CALLER {
            return None;
        }
        *held += 1;
        Some(CallerPlace(Arc::clone(self), address.to_owned()))
    }

    fn over_refusals(&self, address: &str) -> bool {
        let minute = now() / 60;
        self.refusals
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .get(address)
            .is_some_and(|(m, count)| *m == minute && *count >= REFUSALS_PER_MINUTE)
    }
}

// The handshake callback's error is tungstenite's `ErrorResponse`, a whole
// HTTP response: its size is set by the `Callback` trait, not by us.
#[allow(clippy::result_large_err)]
/// A device's WebSocket, from its upgrade on. `deadline` is its first
/// message's, which `first_message_due` ([`close_at`]) holds until dropped.
fn connection(
    hub: &Arc<Hub>,
    stream: TcpStream,
    waiting: Waiting,
    deadline: std::time::Instant,
    first_message_due: Sender<()>,
) -> Result<(), String> {
    let store = hub.store()?;
    let mut login: Option<String> = None;
    let mut address: Option<String> = None;
    // Each read waits at most this long, so the deadline is looked at; and
    // past it, the connection is shut whatever a read is doing
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("cannot time the connection's reads: {e}"))?;
    stream
        .set_write_timeout(Some(WRITE_WAIT))
        .map_err(|e| format!("cannot time the connection's writes: {e}"))?;
    // No device-leg message is larger than one Noise message
    let limits = WebSocketConfig::default()
        .max_message_size(Some(MAX_NOISE_MESSAGE))
        .max_frame_size(Some(MAX_NOISE_MESSAGE));
    let accepted = tungstenite::accept_hdr_with_config(
        stream,
        |request: &Request, response: Response| {
            let header = |name: &str| {
                request
                    .headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            };
            login = header(hub.transport.login_header());
            address = header(hub.transport.address_header()).and_then(|a| caller_address(&a));
            Ok(response)
        },
        Some(limits),
    );
    let mut socket = accepted.map_err(|e| e.to_string())?;
    let at = address.clone().unwrap_or_else(|| "no address".to_owned());
    if hub.over_refusals(&at) {
        return Err(format!("{at} was refused too often this minute"));
    }
    let refuse = |device: Option<&str>, person: Option<&str>, why: &str| {
        if hub.may_refuse_aloud(&at) {
            let _ = store.log(device, person, "refused", Some(why));
        }
        why.to_owned()
    };
    let (Some(person), Some(address)) = (login, address) else {
        return Err(refuse(None, None, hub.transport.no_login()));
    };
    // Before the transport is asked who calls, which costs a command
    let Some(caller_place) = hub.caller_place(&address) else {
        return Err(refuse(
            None,
            Some(&person),
            "too many of its connections are waiting to authenticate",
        ));
    };
    let caller = (hub.whois)(&address)
        .map_err(|e| refuse(None, Some(&person), &format!("cannot tell who calls: {e}")))?;
    if caller.login != person {
        return Err(refuse(
            None,
            Some(&person),
            &format!(
                "{} says {} calls from {}",
                hub.transport, caller.login, caller.node
            ),
        ));
    }
    let mut responder = Responder::new(&hub.bridge_private).map_err(|e| e.to_string())?;
    let hello = binary(&mut socket, deadline).map_err(|e| match e.as_str() {
        TOO_SLOW => refuse(None, Some(&person), TOO_SLOW),
        _ => e,
    })?;
    let noise_key = responder
        .read_hello(&hello)
        .map_err(|e| refuse(None, Some(&person), &format!("handshake: {e}")))?;
    let (answer, session) = responder.answer().map_err(|e| e.to_string())?;
    socket.send(Message::Binary(answer.into())).map_err(ended)?;
    let mut link = Link {
        socket,
        session,
        heard: std::time::Instant::now(),
        scoped_approvals: false,
        task_events: false,
        pause_state: false,
        pause_subset: false,
        held_tasks_sync: false,
        held_task_attachments: false,
        verified_preview: false,
    };
    let known = store
        .device_by_noise_key(&noise_key)
        .map_err(|e| e.to_string())?;
    // Before `authenticated` the device sends `auth` or `pair.request` and
    // nothing else: one the bridge cannot use is answered, then refused
    let unusable_first = |link: &mut Link, device: Option<&str>, error: ErrorBody| {
        let why = format!(
            "the first message is not one the bridge can use: {}",
            error.message
        );
        let _ = link.send(ToDevice::Error(error));
        refuse(device, Some(&person), &why)
    };
    let first = loop {
        if std::time::Instant::now() > deadline {
            return Err(refuse(None, Some(&person), TOO_SLOW));
        }
        match link.receive() {
            Ok(Some(message)) => break message,
            Ok(None) => {}
            Err(Unread::Refused(error)) => return Err(unusable_first(&mut link, None, error)),
            Err(Unread::Ended(why)) if past(deadline, why.clone()) == TOO_SLOW => {
                return Err(refuse(None, Some(&person), TOO_SLOW));
            }
            Err(Unread::Ended(why)) => return Err(why),
        }
    };
    drop(first_message_due);
    let mut device_capabilities = Vec::new();
    let device = match (first.body, known) {
        (
            FromDevice::Auth {
                device,
                sig,
                capabilities,
            },
            Some(known),
        ) if known.id == device => {
            let sig = decode("sig", &sig)
                .map_err(|e| unusable_first(&mut link, Some(&known.id), bad_field(&first.id, e)))?;
            if check_signature(
                &known.device_key,
                Signed::Auth,
                link.session.handshake_hash(),
                &sig,
            )
            .is_err()
            {
                return Err(refuse(
                    Some(&known.id),
                    Some(&person),
                    "the device's signature does not hold",
                ));
            }
            if known.person != person {
                return Err(refuse(
                    Some(&known.id),
                    Some(&person),
                    &format!("the device is {}'s, and {person} is calling", known.person),
                ));
            }
            device_capabilities = capabilities;
            match &known.node {
                Some(node) if *node == caller.node_id => {}
                Some(_) => {
                    return Err(refuse(
                        Some(&known.id),
                        Some(&person),
                        &format!(
                            "the device was paired from another node, and {} is calling",
                            caller.node
                        ),
                    ));
                }
                None => {
                    return Err(refuse(
                        Some(&known.id),
                        Some(&person),
                        "the device was paired before the bridge recorded its node: unpair it and pair it again",
                    ));
                }
            }
            known
        }
        (FromDevice::Auth { .. }, _) => {
            return Err(refuse(None, Some(&person), "an unknown device"));
        }
        (
            FromDevice::PairRequest {
                name,
                device_key,
                proof,
                sig,
                push,
            },
            None,
        ) => {
            let decoded = decode("device_key", &device_key)
                .and_then(|key| Ok((key, decode("proof", &proof)?, decode("sig", &sig)?)));
            let (device_key, proof, sig) =
                decoded.map_err(|e| unusable_first(&mut link, None, bad_field(&first.id, e)))?;
            // A refused pairing counts against its address as any other
            // refusal does: a loop of bad proofs is neither logged past the
            // minute's few nor answered (`over_refusals`).
            let device = pair(
                &store,
                &mut link,
                &caller,
                &noise_key,
                name,
                device_key,
                proof,
                sig,
                push,
                &|why| {
                    refuse(None, Some(&person), why);
                },
            )?;
            let _ = store.log(Some(&device.id), Some(&person), "paired", None);
            device
        }
        _ => {
            return Err(refuse(
                None,
                Some(&person),
                "the first message is neither auth nor a pairing request",
            ));
        }
    };
    hub.open_item_devices
        .lock()
        .unwrap_or_else(crate::bridge::poisoned)
        .remove(&device.id);
    store
        .set_quiet_decisions(
            &device.id,
            device_capabilities.contains(&Capability::HeldTaskDecisions),
        )
        .map_err(|error| error.to_string())?;
    let mut capabilities = hub
        .capabilities_in(&store, &person)
        .map_err(|e| e.to_string())?;
    let is_host = store.host_person().map_err(|e| e.to_string())?.as_deref() == Some(&person);
    if is_host
        && hub.can_update(
            &store,
            &device,
            &person,
            crate::layout::Os::current(),
            || hub.host_update_ready(),
        )
    {
        capabilities.extend(host_update_requests::capabilities(&device_capabilities));
    }
    let held_tasks_sync = is_host && device_capabilities.contains(&Capability::HeldTasksSyncV1);
    if held_tasks_sync {
        capabilities.push(enclos_protocol::device::HELD_TASKS_SYNC_V1.to_owned());
    }
    link.held_task_attachments =
        is_host && device_capabilities.contains(&Capability::HeldTaskAttachmentsV1);
    if link.held_task_attachments {
        capabilities.push(enclos_protocol::device::HELD_TASK_ATTACHMENTS_V1.to_owned());
    }
    // Last, from the very list this connection is sent; set nowhere else.
    link.verified_preview = capabilities
        .iter()
        .any(|word| word == enclos_protocol::device::HOST_UPDATE_VERIFIED_PREVIEW_V1);
    link.send(ToDevice::Authenticated {
        person: person.clone(),
        capabilities,
    })?;
    // Authenticated: no longer among the callers that are few at once
    drop(waiting);
    drop(caller_place);
    let _ = store.device_seen(&device.id);
    let _ = store.log(Some(&device.id), Some(&person), "connected", None);
    hub.ensure_homes(&store);
    let (sender, outbox) = channel();
    link.scoped_approvals = device_capabilities.contains(&Capability::RuntimeApprovalScopes);
    link.task_events = device_capabilities.contains(&Capability::TaskEvents);
    link.pause_state = device_capabilities.contains(&Capability::Pause);
    link.pause_subset = device_capabilities.contains(&Capability::PauseSubset);
    link.held_tasks_sync = held_tasks_sync;
    let this = hub.generations.fetch_add(1, Ordering::Relaxed);
    {
        let mut devices = hub.devices.lock().unwrap_or_else(crate::bridge::poisoned);
        hub.question_device_capabilities(&device.id, &device_capabilities);
        devices.insert(device.id.clone(), (person.clone(), sender, this));
        hub.device_keys
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .insert(
                device.id.clone(),
                (device.noise_key.clone(), device.device_key.clone(), this),
            );
        let mut pause_devices = hub
            .pause_devices
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        if link.pause_state {
            pause_devices.insert(device.id.clone(), this);
        } else {
            pause_devices.remove(&device.id);
        }
    }
    link.socket
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|e| e.to_string())?;
    let ended = run_session_for_route(
        hub,
        &store,
        &mut link,
        &device,
        &person,
        Some(this),
        &outbox,
    );
    {
        // Only this connection's route: the device may have connected again
        let mut devices = hub.devices.lock().unwrap_or_else(crate::bridge::poisoned);
        if devices.get(&device.id).map(|d| d.2) == Some(this) {
            devices.remove(&device.id);
            let mut device_keys = hub
                .device_keys
                .lock()
                .unwrap_or_else(crate::bridge::poisoned);
            if device_keys.get(&device.id).map(|k| k.2) == Some(this) {
                device_keys.remove(&device.id);
            }
            hub.question_device_capabilities(&device.id, &[]);
            let mut pause_devices = hub
                .pause_devices
                .lock()
                .unwrap_or_else(crate::bridge::poisoned);
            if pause_devices.get(&device.id) == Some(&this) {
                pause_devices.remove(&device.id);
            }
        }
    }
    let _ = store.device_seen(&device.id);
    let _ = store.log(
        Some(&device.id),
        Some(&person),
        "disconnected",
        ended.as_ref().err().map(String::as_str),
    );
    // It did not say it left: what was sent since it was last heard may have
    // reached nobody. A second more, as both times are whole seconds.
    if let Err(why) = &ended
        && why != CLOSED
        && why != UNPAIRED
    {
        let silent = link.heard.elapsed().as_secs() as i64 + 1;
        hub.unheard(&store, &person, now() - silent);
    }
    ended
}

#[allow(clippy::too_many_arguments)]
fn pair(
    store: &Store,
    link: &mut Link,
    caller: &Caller,
    noise_key: &[u8],
    name: String,
    device_key: Vec<u8>,
    proof: Vec<u8>,
    sig: Vec<u8>,
    push: Option<enclos_protocol::device::PushToken>,
    log_refusal: &dyn Fn(&str),
) -> Result<Device, String> {
    let person = caller.login.as_str();
    // Shown at the terminal that decides, and in `app devices`
    let name = plain(&name, NAME_CHARS, "unnamed device");
    let refused = |link: &mut Link, why: &str| -> String {
        let _ = link.send(ToDevice::PairRefused {
            reason: why.to_owned(),
        });
        log_refusal(why);
        why.to_owned()
    };
    let codes = store.open_pairings().map_err(|e| e.to_string())?;
    let hash = link.session.handshake_hash().to_vec();
    let Some(code) = codes
        .into_iter()
        .find(|code| check_proof(code, &hash, &proof).is_ok())
    else {
        return Err(refused(link, "bad_proof"));
    };
    // The device holds the key it asks to pair: checked before the code is
    // used, so a request that fails here leaves it for the real device
    if check_signature(&device_key, Signed::Pair, &hash, &sig).is_err() {
        return Err(refused(link, "bad_signature"));
    }
    let request = PairingRequest {
        name: name.clone(),
        person: person.to_owned(),
        node: caller.node.clone(),
        node_id: caller.node_id.clone(),
    };
    if !store
        .use_pairing(&code, &request)
        .map_err(|e| e.to_string())?
    {
        return Err(refused(link, "used"));
    }
    // While the person decides in the terminal, the device's connection is
    // read: that answers its pings (an app drops a connection that does not
    // answer them within its interval, 30 s for the enclos app), and shows
    // when it left, which the terminal is then told.
    link.socket
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|e| e.to_string())?;
    let waited = std::time::Instant::now();
    let decision = loop {
        if let Some(decision) = store.pairing_decision(&code).map_err(|e| e.to_string())? {
            break decision;
        }
        if waited.elapsed() > PAIRING_WAIT {
            return Err(refused(link, "expired"));
        }
        let left = match link.socket.read() {
            Ok(Message::Close(_)) => true,
            // A ping counts as hearing from it: the person may take longer
            // to answer than a session may stay silent
            Ok(_) => {
                link.heard = std::time::Instant::now();
                false
            }
            Err(tungstenite::Error::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                false
            }
            Err(_) => true,
        };
        // The pong a ping asked for goes out now, not with the next message.
        if left || link.socket.flush().is_err() {
            let _ = store.decide_pairing(&code, "gone");
            log_refusal("the device left before the answer");
            return Err("the device left before the answer".to_owned());
        }
    };
    if decision != "accept" {
        return Err(refused(link, "declined"));
    }
    let id = new_id().map_err(|e| e.to_string())?;
    let device = Device {
        // A token of another kind, or not an FCM token, is not kept: the
        // device can give one later with `push.token`.
        push_token: push.and_then(|p| kept_token(store, &id, person, p)),
        id,
        name,
        person: person.to_owned(),
        noise_key: noise_key.to_vec(),
        device_key,
        push_key: random_bytes(32).map_err(|e| e.to_string())?,
        paired: now(),
        seen: None,
        node: Some(caller.node_id.clone()),
    };
    store.add_device(&device).map_err(|e| e.to_string())?;
    // A device that does not get its answer has no id to come back with:
    // it is not kept, and the terminal is told.
    if let Err(e) = link.send(ToDevice::PairAccepted {
        device: device.id.clone(),
        push_key: encode(&device.push_key),
    }) {
        let _ = store.remove_device(&device.id);
        let _ = store.settle_pairing(&code, "gone", None);
        let _ = store.log(
            None,
            Some(person),
            "refused",
            Some("the device left before the answer"),
        );
        return Err(e);
    }
    // The first device paired at the host's terminal names the host's
    // person (ADR 0044), before the terminal reads it.
    if let Ok(true) = store.claim_host(person) {
        eprintln!("enclos app: {person} is the host's person: each agent's Home is theirs");
    }
    let _ = store.settle_pairing(&code, "paired", Some(&device.id));
    Ok(device)
}

/// The token a device gave, at pairing or with `push.token`, when the bridge
/// keeps it: an FCM token (`push::token_ok`). Any other is refused, and the
/// bridge's log says so.
pub(super) fn kept_token(
    store: &Store,
    device: &str,
    person: &str,
    push: enclos_protocol::device::PushToken,
) -> Option<String> {
    if super::push::token_ok(&push.kind, &push.token) {
        return Some(push.token);
    }
    let _ = store.log(
        Some(device),
        Some(person),
        "push token refused",
        Some("not an FCM token"),
    );
    None
}

/// Whether `device` is still paired with the key it connected with: false
/// once it was unpaired, or paired again with another key. A device whose
/// `device_key` or person changed is still paired in this sense: its
/// read-only requests reach their handler, which refuses them with
/// `NotAllowed`; only the mutating ones are stopped earlier, by
/// `still_authorized`.
fn still_paired(store: &Store, device: &Device) -> Result<bool, String> {
    Ok(store
        .device(&device.id)
        .map_err(|e| e.to_string())?
        .is_some_and(|d| d.noise_key == device.noise_key))
}

/// Whether `device` is still paired as `person` with both the keys it
/// connected with — the same three the host's own authority check reads
/// (`host_authority`). Guarding the mutating handlers with it closes the
/// window where `receive` blocked while the device was unpaired or its
/// authority changed: such a request gets no answer and no mutation, not
/// even the refusal a handler would give.
fn still_authorized(store: &Store, device: &Device, person: &str) -> Result<bool, String> {
    Ok(store
        .device(&device.id)
        .map_err(|e| e.to_string())?
        .is_some_and(|d| {
            d.person == person
                && d.noise_key == device.noise_key
                && d.device_key == device.device_key
        }))
}

/// Closes the connection of a device unpaired while it was connected, and
/// says why it ended.
fn cut_off(link: &mut Link) -> String {
    let _ = link.socket.close(None);
    let _ = link.socket.flush();
    UNPAIRED.to_owned()
}

#[cfg(test)]
fn run_session(
    hub: &Arc<Hub>,
    store: &Store,
    link: &mut Link,
    device: &Device,
    person: &str,
    outbox: &Receiver<ToDevice>,
) -> Result<(), String> {
    run_session_for_route(hub, store, link, device, person, None, outbox)
}

/// Authenticated identity and route generation for a connected session.
#[derive(Clone, Copy)]
struct SessionRoute<'a> {
    device: &'a Device,
    person: &'a str,
    generation: Option<u64>,
}

fn run_session_for_route(
    hub: &Arc<Hub>,
    store: &Store,
    link: &mut Link,
    device: &Device,
    person: &str,
    generation: Option<u64>,
    outbox: &Receiver<ToDevice>,
) -> Result<(), String> {
    let route = SessionRoute {
        device,
        person,
        generation,
    };
    // The newest `seq` of the person's messages this connection sent, once
    // its device synced; none before.
    let mut sent: Option<i64> = None;
    // The message with files being sent on this connection: dropped, with
    // its files, when the connection ends first.
    let mut upload: Option<incoming::Upload> = None;
    loop {
        if link.heard.elapsed() > hub.silence {
            return Err(SILENT.to_owned());
        }
        // Unpaired since the last message: it gets nothing more
        if !still_paired(store, device)? {
            return Err(cut_off(link));
        }
        drain(hub, store, link, route, outbox, &mut sent)?;
        let message = match link.receive() {
            Ok(Some(message)) => message,
            Ok(None) => continue,
            Err(Unread::Refused(error)) => {
                link.send(ToDevice::Error(error))?;
                // A malformed part, or any line unread, drops the message with files
                if let Some(answer) = incoming::dropped(&mut upload) {
                    link.send(answer)?;
                }
                continue;
            }
            Err(Unread::Ended(why)) => return Err(why),
        };
        #[cfg(test)]
        if let Some(hook) = hub
            .received
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .as_ref()
        {
            hook(&message.body);
        }
        // Unpaired or re-keyed while this message was in flight — the check
        // at the top of the loop ran before `receive`, which may have
        // blocked — the connection ends here, on any request: it gets no
        // answer, not even the refusal a handler would give.
        if !still_paired(store, device)? {
            return Err(cut_off(link));
        }
        // A mutating request from a device whose authority changed while it
        // was in flight — `device_key` or person, which `still_paired` does
        // not read — gets no answer and no mutation either. Read-only
        // requests still reach their handler, which refuses a stale
        // authority with `NotAllowed`.
        if matches!(
            message.body,
            FromDevice::ConversationNew { .. }
                | FromDevice::ConversationRename { .. }
                | FromDevice::ConversationRead { .. }
                | FromDevice::ConversationDelete { .. }
                | FromDevice::ConversationArchive { .. }
                | FromDevice::GroupNew { .. }
                | FromDevice::GroupStop { .. }
                | FromDevice::MessageSend { .. }
                | FromDevice::PushTokenUpdate(_)
                | FromDevice::DeviceForget
                | FromDevice::QuestionAnswer { .. }
                | FromDevice::QuestionClose { .. }
        ) && !still_authorized(store, device, person)?
        {
            return Err(cut_off(link));
        }
        match message.body {
            FromDevice::UsageGet {
                since,
                bucket,
                offset,
                sandbox,
                agent,
                cost,
            } => runtime_usage::usage_get(
                hub,
                store,
                link,
                device,
                person,
                message.id,
                runtime_usage::Asked {
                    since,
                    bucket,
                    offset,
                    sandbox,
                    agent,
                    cost,
                },
            )?,
            FromDevice::Audit { before } => {
                let response = hub
                    .host_audit(store, device, person, message.id, before)
                    .unwrap_or_else(ToDevice::Error);
                link.send(response)?;
            }
            FromDevice::AgentNameGet { agent } => {
                match hub.get_agent_name(store, device, person, &agent, message.id.to_string()) {
                    Ok(name) => link.send(name)?,
                    Err(error) => link.send(ToDevice::Error(error))?,
                }
            }
            FromDevice::AgentNameSet(edit) => {
                match hub.set_agent_name(store, device, person, &edit, message.id.to_string()) {
                    Ok(name) => link.send(name)?,
                    Err(error) => {
                        if error.code == enclos_protocol::plugin::ErrorCode::Conflict
                            && let Ok(ToDevice::AgentName(mut current)) = hub.get_agent_name(
                                store,
                                device,
                                person,
                                &edit.agent,
                                message.id.to_string(),
                            )
                        {
                            current.of.clear();
                            link.send(ToDevice::AgentName(current))?;
                        }
                        link.send(ToDevice::Error(error))?;
                    }
                }
            }
            FromDevice::OpenItemDismiss {
                kind,
                item,
                agent,
                version,
            } => {
                let result = hub.dismiss_open_item(
                    store,
                    device,
                    person,
                    message.id.clone(),
                    open_items::ReminderRef {
                        kind,
                        id: &item,
                        agent: agent.as_deref(),
                        version: &version,
                    },
                );
                link.send(result.unwrap_or_else(ToDevice::Error))?;
            }
            FromDevice::QuestionClose { question, revision } => {
                let result = hub.question_close(
                    store,
                    device,
                    person,
                    message.id.clone(),
                    question,
                    revision,
                );
                link.send(result.unwrap_or_else(ToDevice::Error))?;
            }
            FromDevice::QuestionAnswer {
                question,
                revision,
                answer,
            } => {
                let request = questions::AnswerRequest {
                    question,
                    revision,
                    answer,
                };
                if let Err(error) = hub.question_answer_on_connection(
                    store,
                    device,
                    person,
                    message.id,
                    request,
                    link.scoped_approvals,
                ) {
                    link.send(ToDevice::Error(error))?;
                }
            }
            FromDevice::FeatureProgressGet { agent } => {
                link.send(hub.feature_progress(store, device, person, message.id, agent))?;
            }
            FromDevice::HeldTaskStatusGet { agent } => {
                link.send(hub.held_task_status(store, device, person, message.id, agent))?;
            }
            FromDevice::HeldTaskResume {
                agent,
                task,
                revision,
            } => {
                let request = held_tasks::ResumeRequest {
                    agent,
                    task,
                    revision,
                };
                if let Err(error) = hub.held_task_resume(store, device, person, message.id, request)
                {
                    link.send(ToDevice::Error(error))?;
                }
            }
            FromDevice::HeldTaskAnswer {
                agent,
                task,
                revision,
                answer,
            } => {
                let request = held_tasks::ResumeRequest {
                    agent,
                    task,
                    revision,
                };
                match hub.held_task_answer(store, device, person, &message.id, &request, &answer) {
                    Err(error) => link.send(ToDevice::Error(error))?,
                    Ok((conversation, said, card)) => {
                        // The person's message, as a `message.send` of theirs:
                        // kept for an agent that cannot be reached yet. The
                        // answer is not held, and the reply is not errored, as
                        // before #376.
                        let given = send_written(
                            hub,
                            store,
                            device,
                            &conversation,
                            message.id.clone(),
                            said.text,
                            SendWait::Never,
                            Wrote::Bridge,
                        );
                        let refused = match &given {
                            Ok(Some(ToDevice::Error(error)))
                                if error.code != ErrorCode::AgentUnavailable =>
                            {
                                Some(error.clone())
                            }
                            _ => None,
                        };
                        if given.is_err() || refused.is_some() {
                            hub.held_task_unanswered(
                                store,
                                device,
                                person,
                                &request,
                                answer.kind(),
                                &said.answer,
                            );
                        }
                        given?;
                        if let Some(error) = refused {
                            link.send(ToDevice::Error(error))?;
                        } else {
                            // After the echo, which the outbox holds
                            drain(hub, store, link, route, outbox, &mut sent)?;
                            link.send(ToDevice::HeldTaskResult {
                                of: message.id,
                                held_task: card,
                            })?;
                        }
                    }
                }
            }
            FromDevice::HeldTaskGet { agent, task } => {
                if let Err(error) = hub.held_task_get(
                    store,
                    device,
                    person,
                    message.id.clone(),
                    agent,
                    task.to_string(),
                ) {
                    link.send(ToDevice::Error(error))?;
                }
            }
            FromDevice::HeldTaskBoard {
                agent,
                task,
                revision,
            } => {
                let request = held_tasks::ResumeRequest {
                    agent,
                    task,
                    revision,
                };
                let answer = hub.task_board_link(store, device, person, message.id, request);
                link.send(answer.unwrap_or_else(ToDevice::Error))?;
            }
            FromDevice::TaskGet { agent, task } => {
                if let Err(error) = hub.task_get(store, device, person, message.id, agent, task) {
                    link.send(ToDevice::Error(error))?;
                }
            }
            FromDevice::RoutineRequest { agent, request } => {
                if let Err(error) =
                    hub.routine_request(store, device, person, &agent, message.id, request)
                {
                    link.send(ToDevice::Error(error))?;
                }
            }
            FromDevice::ModelRequest { agent, request } => {
                if let Err(error) =
                    hub.model_request(store, device, person, &agent, message.id, request)
                {
                    link.send(ToDevice::Error(error))?;
                }
            }
            FromDevice::AgentAvatarGet { agent } => {
                link.send(hub.avatar_get_reply(store, device, person, &agent, message.id))?;
            }
            FromDevice::AgentAvatarSet(edit) => {
                for reply in hub.avatar_set_replies(store, device, person, &edit, message.id) {
                    link.send(reply)?;
                }
            }
            FromDevice::SandboxPolicyGet { sandbox } => {
                let result = hub
                    .policy_authority(store, device, person, &sandbox)
                    .and_then(|name| hub.managed_policy(store, &name));
                match result {
                    Ok(mut state) => {
                        state.of = message.id.to_string();
                        link.send(policy::fitting(ToDevice::SandboxPolicy(state), &message.id))?;
                    }
                    Err(e) => link.send(ToDevice::Error(enclos_protocol::plugin::ErrorBody {
                        of: Some(message.id),
                        code: enclos_protocol::plugin::ErrorCode::NotAllowed,
                        message: e,
                    }))?,
                }
            }
            FromDevice::SandboxPolicyPreview {
                sandbox,
                base,
                change,
            } => {
                let result = hub
                    .policy_authority(store, device, person, &sandbox)
                    .and_then(|name| {
                        hub.engine(crate::state::Wait::Background)
                            .mobile_policy_preview(&name, &base, &change)
                            .map_err(|e| e.to_string())
                    });
                match result {
                    Ok(mut preview) => {
                        preview.of = message.id.to_string();
                        link.send(policy::fitting(
                            ToDevice::SandboxPolicyPreview(preview),
                            &message.id,
                        ))?;
                    }
                    Err(e) => link.send(ToDevice::Error(enclos_protocol::plugin::ErrorBody {
                        of: Some(message.id),
                        code: enclos_protocol::plugin::ErrorCode::NotAllowed,
                        message: e,
                    }))?,
                }
            }
            FromDevice::SandboxPolicyApply { sandbox, edit } => {
                let result = hub
                    .policy_authority(store, device, person, &sandbox)
                    .map_err(|e| ErrorBody {
                        of: Some(message.id.clone()),
                        code: ErrorCode::NotAllowed,
                        message: e,
                    })
                    .and_then(|name| {
                        hub.apply_managed_policy(store, device, person, &name, &edit, &message.id)
                    });
                match result {
                    Ok(state) => link.send(ToDevice::SandboxPolicy(state))?,
                    Err(error) => link.send(ToDevice::Error(error))?,
                }
            }
            FromDevice::ApprovalDecide {
                request,
                revision,
                approve,
            } => {
                let answer = hub.decide_access(store, device, person, &request, &revision, approve);
                if let Err(e) = answer {
                    link.send(ToDevice::Error(enclos_protocol::plugin::ErrorBody {
                        of: Some(message.id),
                        code: enclos_protocol::plugin::ErrorCode::NotAllowed,
                        message: e,
                    }))?;
                } else {
                    link.send(ToDevice::Ack { of: message.id })?;
                }
            }
            FromDevice::Sandboxes
            | FromDevice::Runtimes
            | FromDevice::SandboxCreate { .. }
            | FromDevice::RuntimeInstall { .. } => {
                if hub.provisioning.is_none() {
                    link.send(ToDevice::Error(ErrorBody {
                        of: Some(message.id),
                        code: ErrorCode::NotAllowed,
                        message: "This bridge does not offer provisioning.".into(),
                    }))?;
                    continue;
                }
                if let Err((code, message_text)) = hub.host_authority(store, device, person) {
                    link.send(ToDevice::Error(ErrorBody {
                        of: Some(message.id),
                        code,
                        message: message_text,
                    }))?;
                    continue;
                }
                let operation = match message.body {
                    FromDevice::Sandboxes => {
                        match hub
                            .provisioning
                            .as_ref()
                            .expect("provisioning request checked")
                            .sandboxes()
                        {
                            Ok(listed) => {
                                hub.log_release_notes(person, &listed.notes);
                                link.send(policy::fitting(
                                    ToDevice::SandboxesList {
                                        sandboxes: listed.sandboxes,
                                    },
                                    &message.id,
                                ))?;
                                // At once with what is kept; a fresh list
                                // follows the lookup.
                                if listed.lookup_due {
                                    hub.look_up_releases(person);
                                }
                            }
                            Err(why) => link.send(operation_failed(message.id, &why))?,
                        }
                        continue;
                    }
                    FromDevice::Runtimes => {
                        link.send(ToDevice::RuntimesList {
                            runtimes: hub
                                .provisioning
                                .as_ref()
                                .expect("provisioning request checked")
                                .runtimes(),
                        })?;
                        continue;
                    }
                    FromDevice::SandboxCreate { sandbox, template } => {
                        Operation::create(&sandbox, &template)
                    }
                    FromDevice::RuntimeInstall { sandbox, runtime } => {
                        Operation::install(&sandbox, &runtime)
                    }
                    _ => unreachable!("matched provisioning requests"),
                };
                match operation {
                    Ok(operation) => {
                        if let Err(error) = hub.begin(store, operation, message.id, device, person)
                        {
                            link.send(ToDevice::Error(error))?;
                        }
                    }
                    Err(why) => link.send(ToDevice::Error(ErrorBody {
                        of: Some(message.id),
                        code: ErrorCode::BadMessage,
                        message: why,
                    }))?,
                }
            }
            FromDevice::RuntimeUpdatePreview { sandbox } => {
                if let Err(error) =
                    hub.begin_update_preview(store, &sandbox, message.id, device, person)
                {
                    link.send(ToDevice::Error(error))?;
                }
            }
            FromDevice::RuntimeUpdate { sandbox, preview } => {
                match hub.begin_update(store, &sandbox, &preview, message.id, device, person) {
                    Ok(Some(state)) => link.send(ToDevice::RuntimeUpdateState(state))?,
                    Ok(None) => {}
                    Err(error) => link.send(ToDevice::Error(error))?,
                }
            }
            FromDevice::RuntimeUpdateStatus { sandbox, operation } => {
                match hub.update_status(store, &sandbox, operation, message.id, device, person) {
                    Ok(state) => link.send(ToDevice::RuntimeUpdateState(state))?,
                    Err(error) => link.send(ToDevice::Error(error))?,
                }
            }
            FromDevice::HostUpdateConfirm(request) => {
                link.send(hub.host_operation(
                    store,
                    device,
                    person,
                    message.id.clone(),
                    message.id,
                    Some(request.preview),
                ))?;
            }
            FromDevice::HostUpdateStatus(request) => {
                link.send(hub.host_operation(
                    store,
                    device,
                    person,
                    message.id,
                    request.operation,
                    None,
                ))?;
            }
            FromDevice::HostUpdatePreview(_) => {
                link.send(hub.host_update_preview(store, device, person, message.id))?;
            }
            FromDevice::HostUpdateTrackPreview(request) => {
                link.send(hub.host_update_track_preview(
                    (store, device, person),
                    message.id,
                    request.track,
                ))?;
            }
            FromDevice::HostUpdateVerifiedPreview(request) => {
                link.send(hub.host_update_verified_preview(
                    (store, device, person),
                    message.id,
                    request.target,
                    link.verified_preview,
                ))?;
            }
            FromDevice::Pause {
                revision,
                sandboxes,
            } => {
                if let Err(error) = hub.begin_pause(
                    store,
                    false,
                    revision,
                    sandboxes,
                    link.pause_subset,
                    message.id,
                    device,
                    person,
                ) {
                    link.send(ToDevice::Error(error))?;
                }
            }
            FromDevice::Resume {
                revision,
                sandboxes,
            } => {
                if let Err(error) = hub.begin_pause(
                    store,
                    true,
                    revision,
                    sandboxes,
                    link.pause_subset,
                    message.id,
                    device,
                    person,
                ) {
                    link.send(ToDevice::Error(error))?;
                }
            }
            FromDevice::ApprovalClose { request } => {
                match hub.close_access(store, device, person, &request) {
                    Ok(()) => link.send(ToDevice::Ack { of: message.id })?,
                    Err(e) => link.send(ToDevice::Error(ErrorBody {
                        of: Some(message.id),
                        code: ErrorCode::NotAllowed,
                        message: e,
                    }))?,
                }
            }
            FromDevice::Agents => {
                let answer = match hub.agents_answer(store, person)? {
                    Ok(answer) => answer,
                    Err(reason) => {
                        link.send(ToDevice::Error(enclos_protocol::plugin::ErrorBody {
                            of: Some(message.id),
                            code: enclos_protocol::plugin::ErrorCode::BadMessage,
                            message: reason,
                        }))?;
                        continue;
                    }
                };
                for answer in answer {
                    link.send(answer)?;
                }
                hub.open_plugins();
            }
            FromDevice::ConversationNew {
                conversation,
                agent,
            } => {
                let Some((sandbox, name)) = agent.split_once('/') else {
                    continue;
                };
                // A Home is the bridge's to make, for the host's person.
                if is_home(conversation.as_str())
                    || !hub
                        .sees_agent_in(store, person, &agent)
                        .map_err(|e| e.to_string())?
                {
                    continue;
                }
                let (_, _, owner) = store
                    .conversation(conversation.as_str(), sandbox, name, person)
                    .map_err(|e| e.to_string())?;
                // The person's other devices learn of it too. An id that is
                // someone else's conversation already stays theirs, and
                // nothing of it is told.
                if owner == person {
                    hub.deliver_conversation(store, person, conversation.as_str());
                }
            }
            FromDevice::GroupNew {
                conversation,
                members,
                title,
            } => {
                let made = group_turns::new_group(
                    hub,
                    store,
                    person,
                    conversation.as_str(),
                    &members,
                    title,
                )?;
                if let Err(why) = made {
                    link.send(ToDevice::Error(ErrorBody {
                        of: Some(message.id),
                        code: enclos_protocol::plugin::ErrorCode::BadMessage,
                        message: why,
                    }))?;
                }
            }
            FromDevice::GroupStop { conversation } => {
                group_turns::stop_group(hub, store, person, conversation.as_str())?;
            }
            FromDevice::MessageSend {
                conversation,
                text,
                spoken,
                voice,
            } => {
                let answered = if !VoiceConversation::fits(voice.as_ref(), spoken) {
                    Ok(Some(ToDevice::Error(ErrorBody {
                        of: Some(message.id),
                        code: ErrorCode::BadMessage,
                        message:
                            "a message of a voice conversation is spoken, or asks for its summary"
                                .to_owned(),
                    })))
                } else if spoken || voice.is_some() {
                    send_written(
                        hub,
                        store,
                        device,
                        &conversation,
                        message.id,
                        text,
                        SendWait::ForRestart,
                        if spoken {
                            Wrote::Spoken(voice)
                        } else {
                            Wrote::Summary(voice)
                        },
                    )
                } else {
                    send(
                        hub,
                        store,
                        device,
                        &conversation,
                        message.id,
                        text,
                        SendWait::ForRestart,
                    )
                };
                if let Some(answer) = answered? {
                    // After the echo, which the outbox holds
                    drain(hub, store, link, route, outbox, &mut sent)?;
                    link.send(answer)?;
                }
            }
            FromDevice::MessageBegin(begin) => {
                let begun = incoming::begin(hub, store, device, &mut upload, message.id, begin)?;
                if let Some(answer) = begun {
                    link.send(answer)?;
                }
            }
            FromDevice::MessagePart(part) => {
                let answer = incoming::part(hub, store, device, &mut upload, message.id, part)?;
                if let Some(answer) = answer {
                    // After the echo, which the outbox holds
                    drain(hub, store, link, route, outbox, &mut sent)?;
                    link.send(answer)?;
                }
            }
            FromDevice::ConversationRename {
                conversation,
                title,
            } => {
                rename(hub, store, person, &conversation, &title)?;
            }
            FromDevice::ConversationRead { conversation, seq } => {
                read(hub, store, person, &conversation, seq)?;
            }
            FromDevice::ConversationDelete { conversation } => {
                hub.request_deletion(device, message.id, conversation);
            }
            FromDevice::AgentsRemoved => match hub.removed_agents(store, person) {
                Ok(agents) => link.send(ToDevice::AgentsRemovedList { agents })?,
                Err(mut error) => {
                    error.of = Some(message.id);
                    link.send(ToDevice::Error(error))?;
                }
            },
            FromDevice::AgentForget { agent } => {
                match hub.forget_agent(store, device, person, &agent) {
                    Ok(()) => {
                        // Its `conversation.deleted`, in this device's outbox
                        // with the others', precede the `ack`.
                        drain(hub, store, link, route, outbox, &mut sent)?;
                        link.send(ToDevice::Ack { of: message.id })?;
                    }
                    Err(mut error) => {
                        error.of = Some(message.id);
                        link.send(ToDevice::Error(error))?;
                    }
                }
            }
            FromDevice::ConversationArchive {
                conversation,
                archived,
            } => match archive_conversation(hub, store, person, conversation.as_str(), archived) {
                Ok(info) => {
                    // Canonical metadata precedes the Ack, including retries.
                    // Revisions let devices discard older queued broadcasts.
                    link.send(ToDevice::Conversation(info))?;
                    link.send(ToDevice::Ack { of: message.id })?;
                }
                Err(e) => link.send(ToDevice::Error(e.body(message.id)))?,
            },
            FromDevice::Sync { since, open_items } => {
                if open_items {
                    hub.open_item_devices
                        .lock()
                        .unwrap_or_else(crate::bridge::poisoned)
                        .insert(device.id.clone());
                }
                for id in store.deletions(person).map_err(|e| e.to_string())? {
                    if let Ok(conversation) = ConversationId::new(id) {
                        link.send(ToDevice::ConversationDeleted { conversation })?;
                    }
                }
                if store.host_person().map_err(|e| e.to_string())?.as_deref() == Some(person) {
                    // A log that cannot be read must not end the device's session.
                    if let Err(e) = hub.dismiss_probe_requests(store) {
                        eprintln!("enclos app approvals: {e}");
                    }
                    for a in store.approvals().map_err(|e| e.to_string())? {
                        let what = format!("policy request {}", a.request);
                        let body = ToDevice::Approval(a);
                        if fits_device(&body) {
                            link.send(body)?;
                        } else {
                            log_too_large(store, &device.id, person, &what, &body);
                        }
                    }
                    // Every kept task, whatever `since` (ADR 0068)
                    for task in hub.tasks_for_sync(store, person)? {
                        let what = format!("task {}", task.id);
                        let body = ToDevice::Task { task };
                        if fits_device(&body) {
                            link.send(body)?;
                        } else {
                            log_too_large(store, &device.id, person, &what, &body);
                        }
                    }
                }
                // Every conversation first, archived or active, named or empty,
                // then the messages. Metadata does not depend on `since`.
                for c in store.conversations(person).map_err(|e| e.to_string())? {
                    if let Some(info) = conversation_info(store, c) {
                        let what = format!("conversation {}'s details", info.conversation.as_str());
                        let body = ToDevice::Conversation(info);
                        if fits_device(&body) {
                            link.send(body)?;
                        } else {
                            log_too_large(store, &device.id, person, &what, &body);
                        }
                    }
                }
                // Pending cards must refresh even when their introduction predates `since`.
                let questions = if open_items {
                    store.open_questions_for(person)
                } else {
                    store.pending_questions_for(person)
                }
                .map_err(|e| e.to_string())?;
                let host = store.host_person().map_err(|e| e.to_string())?;
                for question in questions {
                    if link.supports_question(&question.info.definition)
                        && hub.shows_question_with_host(host.as_deref(), person, &question.info)
                    {
                        link.send(ToDevice::Question {
                            question: question.info,
                        })?;
                    }
                }
                // Legacy (non-opted-in) peers receive held/answered cards as
                // individual `held_task` frames before history, unchanged.
                if !link.held_tasks_sync {
                    // Held tasks' cards still held or answered, whatever `since`:
                    // a card's first message may predate it, and a device that
                    // lost an answer's reply learns it was taken (ADR 0073).
                    for card in store
                        .synced_held_tasks_for(person)
                        .map_err(|e| e.to_string())?
                    {
                        let body = ToDevice::HeldTask {
                            held_task: card.info,
                        };
                        if fits_device(&body) {
                            link.send(body)?;
                        }
                    }
                }
                // Where each group's discussion is, before its messages.
                for c in store.conversations(person).map_err(|e| e.to_string())? {
                    if let Some(state) = hub.group_state(store, &c.id) {
                        link.send(ToDevice::GroupState(state))?;
                    }
                }
                // Read before the history: a message stored after it has a
                // higher `seq`
                let newest = store.newest_seq().map_err(|e| e.to_string())?;
                let cursor = send_history(hub, store, link, &device.id, person, since, true)?;
                if open_items {
                    for frame in hub.open_item_frames(store, person)? {
                        link.send(frame)?;
                    }
                }
                if link.pause_state
                    && let Some(pausing) = hub.pausing.as_ref()
                {
                    match pausing.state() {
                        Ok(view) => {
                            let is_host =
                                store.host_person().map_err(|e| e.to_string())?.as_deref()
                                    == Some(person);
                            let body = view.to_device_message(is_host);
                            if fits_device(&body) {
                                link.send(body)?;
                            } else {
                                log_too_large(store, &device.id, person, "pause state", &body);
                            }
                        }
                        Err(err) => {
                            eprintln!(
                                "enclos app: pause state could not be read: {}",
                                err.message()
                            );
                        }
                    }
                }
                let shown = if cursor.sent > since {
                    cursor.sent
                } else {
                    since.min(newest)
                };
                sent = Some(sent.map_or(shown, |s| s.max(shown)));
                if link.held_tasks_sync {
                    send_held_tasks_sync(hub, store, link, route, outbox, &mut sent)?;
                }
                link.send(ToDevice::Synced { seq: cursor.synced })?;
            }
            FromDevice::AttachmentGet { attachment, offset } => {
                send_attachment(hub, store, link, route, &attachment, offset, message.id)?;
            }
            FromDevice::Artefacts { sandbox } => {
                artefacts::list(hub, store, link, person, &sandbox, message.id)?;
            }
            // No bridge fetches artefacts yet: the offset is never read.
            FromDevice::ArtefactGet {
                sandbox,
                artefact,
                offset: _,
            } => {
                artefacts::get(hub, store, link, person, &sandbox, &artefact, message.id)?;
            }
            FromDevice::PushTokenUpdate(push) => {
                if let Some(token) = kept_token(store, &device.id, person, push) {
                    store
                        .set_push_token(&device.id, &token)
                        .map_err(|e| e.to_string())?;
                }
            }
            // The person forgot this host on the device: unpaired, as
            // `enclos app unpair` does, then the connection ends. The
            // conversations stay, the person's.
            FromDevice::DeviceForget => {
                // Not audited, not forgotten: the device stays paired, and
                // hears why
                if let Err(why) = forget(hub, store, device, person) {
                    link.send(ToDevice::Error(ErrorBody {
                        of: Some(message.id),
                        code: ErrorCode::Internal,
                        message: format!("this host was not forgotten: {why}"),
                    }))?;
                    continue;
                }
                // Unpaired whether or not the answer reaches the device: a
                // failure to send it is not why the connection ended.
                let _ = link.send(ToDevice::Ack { of: message.id });
                let _ = link.socket.close(None);
                let _ = link.socket.flush();
                return Ok(());
            }
            _ => {}
        }
    }
}

/// Sends what the connection's outbox holds. A message of the person's goes
/// to the device only once it synced (`sent` is the newest `seq` the
/// connection sent then), and with every message of the person's stored
/// before it that the connection has not sent, read from the store in `seq`
/// order: two messages stored at once may reach the outbox in the other
/// order. So the newest `seq` a device holds always comes with every one
/// before it, and a device that syncs from it misses none, whenever the
/// connection ends (`docs/protocol.md`, `sync`). A message is stored before
/// it is passed on, so the one the outbox holds is in the store.
fn drain(
    hub: &Hub,
    store: &Store,
    link: &mut Link,
    route: SessionRoute<'_>,
    outbox: &Receiver<ToDevice>,
    sent: &mut Option<i64>,
) -> Result<(), String> {
    while let Ok(message) = outbox.try_recv() {
        match message {
            ToDevice::Message(m) => {
                if let Some(after) = *sent
                    && m.seq > after
                {
                    *sent = Some(
                        send_history(
                            hub,
                            store,
                            link,
                            &route.device.id,
                            route.person,
                            after,
                            !link.held_tasks_sync,
                        )?
                        .sent,
                    );
                }
            }
            other => deliver_outbox_frame(
                hub,
                store,
                link,
                route.device,
                route.person,
                route.generation,
                other,
            )?,
        }
    }
    Ok(())
}

/// Sends a non-message frame drained from a connection's outbox, re-authorizing
/// host-scoped inventory frames at actual delivery time.
fn deliver_outbox_frame(
    hub: &Hub,
    store: &Store,
    link: &mut Link,
    device: &Device,
    person: &str,
    generation: Option<u64>,
    frame: ToDevice,
) -> Result<(), String> {
    match frame {
        body @ ToDevice::SandboxesList { .. } => {
            send_host_scoped_frame(hub, store, link, device, person, generation, body)
        }
        other => link.send(other),
    }
}

/// Authorizes a queued host-scoped inventory frame at the delivery-time
/// snapshot before sending.
///
/// The plaintext envelope is prepared before the delivery-time authority check
/// so a rejected delivery mutates no Noise transport state and writes no bytes.
/// [`Hub::host_delivery_authorized`] checks the registered route generation,
/// authenticated device keys, and a single-statement SQLite snapshot of host
/// identity and paired device keys, then releases all locks before
/// `link.send_prepared` so stalled transport never holds a global lock or
/// blocks SQLite writers.
fn send_host_scoped_frame(
    hub: &Hub,
    store: &Store,
    link: &mut Link,
    device: &Device,
    person: &str,
    generation: Option<u64>,
    body: ToDevice,
) -> Result<(), String> {
    let body = for_device(body, link.task_events);
    let id = MessageId::new(new_id().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let plain = encode_line(&Envelope::new(id, body));
    #[cfg(test)]
    if let Some(generation) = generation {
        let hook = hub
            .before_host_delivery
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .clone();
        if let Some(hook) = hook {
            hook(&device.id, generation);
        }
    }
    if !hub.host_delivery_authorized(store, device, person, generation) {
        return Ok(());
    }
    link.send_prepared(&plain)?;
    #[cfg(test)]
    if let Some(generation) = generation {
        let hook = hub
            .after_host_delivery
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .clone();
        if let Some(hook) = hook {
            hook(&device.id, generation);
        }
    }
    Ok(())
}

/// Serializes `body` with a fresh message id and checks its exact wire size
/// against [`MAX_DEVICE_MESSAGE`]. Returns `Ok(None)` if the exact serialized
/// bytes exceed the device frame limit.
fn prepare_device_frame(body: ToDevice) -> Result<Option<Vec<u8>>, String> {
    let id = MessageId::new(new_id().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let plain = encode_line(&Envelope::new(id, body));
    if plain.len() <= MAX_DEVICE_MESSAGE {
        Ok(Some(plain))
    } else {
        Ok(None)
    }
}

/// The most bytes of prepared `held_tasks.sync.item` frames one transaction
/// stages before it sends them: more ends it `complete: false`.
const MAX_HELD_TASKS_SYNC_BYTES: usize = 4 * 1024 * 1024;
/// The longest a transaction may take from its cut to its last prepared
/// frame: longer ends it `complete: false`.
const MAX_HELD_TASKS_SYNC_PREPARE: Duration = Duration::from_secs(5);

/// The bounds one `held_tasks.sync.v1` transaction is prepared within.
struct HeldSyncLimits {
    bytes: usize,
    prepare: Duration,
}

const HELD_SYNC_LIMITS: HeldSyncLimits = HeldSyncLimits {
    bytes: MAX_HELD_TASKS_SYNC_BYTES,
    prepare: MAX_HELD_TASKS_SYNC_PREPARE,
};

/// What a `held_tasks.sync.v1` cut took, all under `hub.held_sync_order`.
struct HeldSyncCut {
    /// Every frame queued for the connection before the cut, in order.
    pre_cut: Vec<ToDevice>,
    /// The store's `held` and `answered` cards at the cut, or why not.
    snapshot: Result<crate::bridge::store::CompleteHeldTasksSnapshot, String>,
    /// When the snapshot is not complete (or the person is not the host's):
    /// the cards a peer without `held_tasks.sync.v1` is sent at sync, read
    /// at the same cut, so the device still gets each card it can read.
    fallback: Vec<enclos_protocol::held_task::HeldTaskInfo>,
    /// When the cut was taken.
    at: Instant,
}

/// Takes a `held_tasks.sync.v1` cut for `device`'s connection: drains its
/// outbox and reads the store under `hub.held_sync_order`. This orders
/// writes and their enqueues on this connection, when those enqueues occur.
/// The snapshot itself only lists in-scope cards.
fn take_held_sync_cut(
    hub: &Hub,
    store: &Store,
    device: &Device,
    person: &str,
    outbox: &Receiver<ToDevice>,
) -> HeldSyncCut {
    use crate::bridge::store::CompleteHeldTasksSnapshot;
    #[cfg_attr(not(test), allow(unused_mut))]
    let mut order = hub
        .held_sync_order
        .lock()
        .unwrap_or_else(crate::bridge::poisoned);
    let pre_cut: Vec<ToDevice> = outbox.try_iter().collect();
    let snapshot = if order.has_pending_store_writes() {
        Ok(CompleteHeldTasksSnapshot::Incomplete(
            "the store has unrecorded resumes or pending expiries".into(),
        ))
    } else {
        store
            .complete_held_tasks_for_host(person, device)
            .map_err(|e| format!("held task snapshot query failed: {e}"))
    };
    let fallback = match &snapshot {
        Ok(CompleteHeldTasksSnapshot::Complete(_) | CompleteHeldTasksSnapshot::NotAuthorized) => {
            vec![]
        }
        _ => match store.synced_held_tasks_for(person) {
            Ok(cards) => cards.into_iter().map(|card| card.info).collect(),
            Err(e) => {
                eprintln!("enclos app: held tasks could not be read for {person}'s sync: {e}");
                vec![]
            }
        },
    };
    let at = Instant::now();
    #[cfg(test)]
    if let Some(hook) = order.at_cut.take() {
        hook();
    }
    drop(order);
    HeldSyncCut {
        pre_cut,
        snapshot,
        fallback,
        at,
    }
}

/// What a sync sends of held cards, in order.
#[derive(Debug)]
enum HeldSyncPlan {
    /// The device is no longer paired with the keys it connected with.
    CutOff,
    Send {
        /// First: the frames queued before the cut that are not
        /// superseded, then any per-card fallback.
        before: Vec<ToDevice>,
        /// Then the transaction's exact frames: `begin`, the items, `end`.
        /// None when the person is no longer the host's.
        transaction: Option<Vec<Vec<u8>>>,
        /// Why `end` says `complete: false`, when it does.
        incomplete: Option<String>,
    },
}

/// Plans what a sync sends of `cut`. A complete snapshot drops only the
/// queued `held`/`answered` cards it lists at the same or a later revision;
/// every other queued frame (a card that left `held`/`answered`, a resume's
/// result, a message) goes out before `begin`. An incomplete one keeps
/// every queued frame and adds the per-card list, so cards still reach the
/// device while its `end` says `complete: false`.
fn plan_held_sync(
    cut: HeldSyncCut,
    sync_id: &MessageId,
    limits: &HeldSyncLimits,
) -> Result<HeldSyncPlan, String> {
    use crate::bridge::store::CompleteHeldTasksSnapshot;
    use enclos_protocol::device::{HELD_TASKS_SYNC_SCOPE_VERSION, HELD_TASKS_SYNC_STATES};

    let HeldSyncCut {
        pre_cut,
        snapshot,
        fallback,
        at,
    } = cut;
    let with_fallback =
        |mut before: Vec<ToDevice>, fallback: Vec<enclos_protocol::held_task::HeldTaskInfo>| {
            before.extend(
                fallback
                    .into_iter()
                    .map(|held_task| ToDevice::HeldTask { held_task })
                    .filter(fits_device),
            );
            before
        };
    let cards = match snapshot {
        Ok(CompleteHeldTasksSnapshot::NotAuthorized) => return Ok(HeldSyncPlan::CutOff),
        Ok(CompleteHeldTasksSnapshot::NotHost) => {
            return Ok(HeldSyncPlan::Send {
                before: with_fallback(pre_cut, fallback),
                transaction: None,
                incomplete: None,
            });
        }
        Ok(CompleteHeldTasksSnapshot::Complete(cards)) => Ok(cards),
        Ok(CompleteHeldTasksSnapshot::Incomplete(why)) | Err(why) => Err(why),
    };
    let states = HELD_TASKS_SYNC_STATES.to_vec();
    let end = |count: u32, complete: bool| {
        prepare_device_frame(ToDevice::HeldTasksSyncEnd {
            sync_id: sync_id.clone(),
            scope_version: HELD_TASKS_SYNC_SCOPE_VERSION,
            states: states.clone(),
            count,
            complete,
        })?
        .ok_or_else(|| "held_tasks.sync.end exceeds the device message limit".to_owned())
    };
    let begin = prepare_device_frame(ToDevice::HeldTasksSyncBegin {
        sync_id: sync_id.clone(),
        scope_version: HELD_TASKS_SYNC_SCOPE_VERSION,
        states: states.clone(),
    })?
    .ok_or_else(|| "held_tasks.sync.begin exceeds the device message limit".to_owned())?;
    let aborted = |before: Vec<ToDevice>, why: String| -> Result<HeldSyncPlan, String> {
        Ok(HeldSyncPlan::Send {
            before,
            transaction: Some(vec![begin.clone(), end(0, false)?]),
            incomplete: Some(why),
        })
    };
    let cards = match cards {
        Ok(cards) => cards,
        Err(why) => return aborted(with_fallback(pre_cut, fallback), why),
    };
    let prepared = prepare_held_sync_items(&cards, sync_id, limits, at).and_then(|items| {
        let count = u32::try_from(items.len())
            .map_err(|_| "held task snapshot count overflow".to_owned())?;
        Ok((items, end(count, true)?))
    });
    let (items, end) = match prepared {
        Ok(prepared) => prepared,
        // Every card of the snapshot was read: each still goes on its own.
        Err(why) => {
            let fallback = cards.into_iter().map(|card| card.info).collect();
            return aborted(with_fallback(pre_cut, fallback), why);
        }
    };
    let listed: HashMap<(&str, &str), u64> = cards
        .iter()
        .map(|card| {
            (
                (card.info.agent.as_str(), card.info.task.as_str()),
                card.info.revision,
            )
        })
        .collect();
    let before = pre_cut
        .into_iter()
        .filter(|frame| !superseded_by_snapshot(frame, &listed))
        .collect();
    let mut transaction = Vec::with_capacity(items.len() + 2);
    transaction.push(begin);
    transaction.extend(items);
    transaction.push(end);
    Ok(HeldSyncPlan::Send {
        before,
        transaction: Some(transaction),
        incomplete: None,
    })
}

/// Whether a frame queued before a complete snapshot's cut is a `held` or
/// `answered` card the snapshot lists at the same or a later revision.
fn superseded_by_snapshot(frame: &ToDevice, listed: &HashMap<(&str, &str), u64>) -> bool {
    use enclos_protocol::held_task::HeldTaskState;
    let ToDevice::HeldTask { held_task } = frame else {
        return false;
    };
    matches!(
        held_task.state,
        HeldTaskState::Held | HeldTaskState::Answered
    ) && listed
        .get(&(held_task.agent.as_str(), held_task.task.as_str()))
        .is_some_and(|revision| *revision >= held_task.revision)
}

/// The exact `held_tasks.sync.item` frames of `cards`, each checked against
/// the device message limit, within `limits` counted from the cut `at`.
fn prepare_held_sync_items(
    cards: &[crate::bridge::store::StoredHeldTask],
    sync_id: &MessageId,
    limits: &HeldSyncLimits,
    at: Instant,
) -> Result<Vec<Vec<u8>>, String> {
    let mut items = Vec::with_capacity(cards.len());
    let mut staged = 0usize;
    for (index, card) in cards.iter().enumerate() {
        let index =
            u32::try_from(index).map_err(|_| "held task snapshot index overflow".to_owned())?;
        let plain = prepare_device_frame(ToDevice::HeldTasksSyncItem {
            sync_id: sync_id.clone(),
            index,
            held_task: card.info.clone(),
        })?
        .ok_or_else(|| {
            format!("held_tasks.sync.item {index} exceeds {MAX_DEVICE_MESSAGE} bytes")
        })?;
        staged = staged.saturating_add(plain.len());
        if staged > limits.bytes {
            return Err(format!(
                "held task snapshot exceeds {} staged bytes",
                limits.bytes
            ));
        }
        if at.elapsed() > limits.prepare {
            return Err(format!(
                "held task snapshot took longer than {:?} to prepare",
                limits.prepare
            ));
        }
        items.push(plain);
    }
    Ok(items)
}

#[cfg(test)]
type HeldSyncAfterBegin = Box<dyn FnOnce(&TcpStream) + Send>;

/// Sends a `held_tasks.sync.v1` transaction on an opted-in host session:
/// the frames queued before the cut (less those the snapshot supersedes),
/// then `begin`, the items and `end`. Frames queued after the cut stay in
/// the outbox, for after `end`. A failed send ends the connection with no
/// `end`.
fn send_held_tasks_sync(
    hub: &Hub,
    store: &Store,
    link: &mut Link,
    route: SessionRoute<'_>,
    outbox: &Receiver<ToDevice>,
    sent: &mut Option<i64>,
) -> Result<(), String> {
    let mut cut = take_held_sync_cut(hub, store, route.device, route.person, outbox);
    if !link.held_task_attachments {
        for card in &mut cut.fallback {
            held_attachments::legacy_card(card);
        }
        if let Ok(crate::bridge::store::CompleteHeldTasksSnapshot::Complete(cards)) =
            &mut cut.snapshot
        {
            for card in cards {
                held_attachments::legacy_card(&mut card.info);
            }
        }
    }
    let sync_id =
        MessageId::new(new_id().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let (before, transaction, incomplete) = match plan_held_sync(cut, &sync_id, &HELD_SYNC_LIMITS)?
    {
        HeldSyncPlan::CutOff => return Err(cut_off(link)),
        HeldSyncPlan::Send {
            before,
            transaction,
            incomplete,
        } => (before, transaction, incomplete),
    };
    for frame in before {
        match frame {
            // As `drain` does, without the cards' metadata: that is read
            // now, after the cut, and the snapshot gives each card.
            ToDevice::Message(m) => {
                if let Some(after) = *sent
                    && m.seq > after
                {
                    *sent = Some(
                        send_history(
                            hub,
                            store,
                            link,
                            &route.device.id,
                            route.person,
                            after,
                            false,
                        )?
                        .sent,
                    );
                }
            }
            other => deliver_outbox_frame(
                hub,
                store,
                link,
                route.device,
                route.person,
                route.generation,
                other,
            )?,
        }
    }
    if let Some(why) = &incomplete {
        eprintln!(
            "enclos app: held_tasks.sync.v1 incomplete for {}: {why}",
            route.person
        );
        let _ = store.log(
            Some(&route.device.id),
            Some(route.person),
            "held_tasks_sync_incomplete",
            Some(why),
        );
    }
    #[cfg(test)]
    let mut after_begin = transaction
        .as_ref()
        .and_then(|_| hub.held_sync_after_begin.lock().unwrap().take());
    for plain in transaction.iter().flatten() {
        link.send_prepared(plain)?;
        #[cfg(test)]
        if let Some(hook) = after_begin.take() {
            hook(link.socket.get_ref());
        }
    }
    Ok(())
}

/// Cursors produced by `send_history`.
///
/// `synced` is the held contiguous watermark reported in `ToDevice::Synced`
/// (never advancing past a withheld pending ordinary question), while `sent`
/// tracks the newest `seq` already examined/delivered on this connection so
/// subsequent live outbox events do not replay already-sent later messages.
struct HistoryCursor {
    synced: i64,
    sent: i64,
}

/// Sends the messages of `person`'s conversations after `since`, in `seq`
/// order, each after its question's current metadata, plus any previously
/// withheld question ask messages for `device` whose `seq <= since` once they
/// are no longer withheld (permission returned while pending, or settled).
/// Active pending ordinary questions for agents `person` may not currently
/// talk to are withheld completely (card and message text, without a
/// placeholder) and recorded per device without advancing `synced`, so normal
/// delivery resumes if permission returns while pending or after settlement
/// even if the client reconnects with a `since` past the withheld question. A
/// message whose frame is too large for a device is passed over, said on
/// stderr and in `enclos app log`, and counted as passed, so neither this
/// connection nor the device's next sync stops at it.
fn send_history(
    hub: &Hub,
    store: &Store,
    link: &mut Link,
    device: &str,
    person: &str,
    since: i64,
    emit_held_tasks: bool,
) -> Result<HistoryCursor, String> {
    let host = store.host_person().map_err(|e| e.to_string())?;
    let mut synced = since;
    let mut sent = since;
    let mut withheld = false;

    for m in store
        .withheld_question_messages(device, person)
        .map_err(|e| e.to_string())?
    {
        if m.seq > since {
            // Covered in `seq` order by `store.since(person, since)` below.
            continue;
        }
        let Some(question) = m.question.clone() else {
            continue;
        };
        let Some(current) = store.question(&question).map_err(|e| e.to_string())? else {
            store
                .clear_withheld_question(device, &question)
                .map_err(|e| e.to_string())?;
            continue;
        };
        if current.owner != person {
            store
                .clear_withheld_question(device, &question)
                .map_err(|e| e.to_string())?;
            continue;
        }
        if hub.withholds_question_event_with_host(host.as_deref(), person, &current.info) {
            withheld = true;
            continue;
        }
        if link.supports_question(&current.info.definition)
            && hub.shows_question_with_host(host.as_deref(), person, &current.info)
        {
            link.send(ToDevice::Question {
                question: current.info,
            })?;
        }
        let what = format!("message {} of conversation {}", m.id, m.conversation);
        let body = message_frame(store, m)?;
        if !fits_device(&body) {
            log_too_large(store, device, person, &what, &body);
        } else {
            link.send(body)?;
        }
        store
            .clear_withheld_question(device, &question)
            .map_err(|e| e.to_string())?;
    }

    for m in store.since(person, since).map_err(|e| e.to_string())? {
        sent = m.seq;
        let clear_question = if m.kind == "question" {
            m.question.clone()
        } else {
            None
        };
        if let Some(question) = &m.question
            && let Some(current) = store.question(question).map_err(|e| e.to_string())?
            && current.owner == person
        {
            if hub.withholds_question_event_with_host(host.as_deref(), person, &current.info) {
                store
                    .record_withheld_question(device, question)
                    .map_err(|e| e.to_string())?;
                withheld = true;
                continue;
            }
            if link.supports_question(&current.info.definition)
                && hub.shows_question_with_host(host.as_deref(), person, &current.info)
            {
                link.send(ToDevice::Question {
                    question: current.info,
                })?;
            }
        }
        if !withheld {
            synced = m.seq;
        }
        if emit_held_tasks
            && let Some(task) = &m.held_task
            && let Some(card) = store
                .held_task_in(&m.conversation, task.as_str())
                .map_err(|e| e.to_string())?
            && card.owner == person
        {
            let body = ToDevice::HeldTask {
                held_task: card.info,
            };
            if fits_device(&body) {
                link.send(body)?;
            }
        }
        let what = format!("message {} of conversation {}", m.id, m.conversation);
        let body = message_frame(store, m)?;
        if !fits_device(&body) {
            log_too_large(store, device, person, &what, &body);
        } else {
            link.send(body)?;
        }
        if let Some(question) = &clear_question {
            store
                .clear_withheld_question(device, question)
                .map_err(|e| e.to_string())?;
        }
    }
    // What was heard in a spoken message this device already has: its words
    // can have come while it was away, and no later `seq` carries them
    // (ADR 0085, proposed). The latest few, which a device takes again.
    if since > 0 {
        for (conversation, seq, text) in store
            .heard_until(person, since, HEARD_AGAIN)
            .map_err(|e| e.to_string())?
        {
            if let Ok(conversation) = ConversationId::new(conversation) {
                link.send(ToDevice::MessageHeard {
                    conversation,
                    seq,
                    text,
                })?;
            }
        }
    }
    Ok(HistoryCursor { synced, sent })
}

/// How many heard spoken messages a sync tells again.
const HEARD_AGAIN: usize = 20;

/// The person forgot this host on `device`: its row goes, so its keys
/// open no connection again ("an unknown device"), and the log says so.
/// Audited as `enclos app unpair` is: when the audit log cannot be
/// written, the device stays paired and the request fails.
fn forget(hub: &Hub, store: &Store, device: &Device, person: &str) -> Result<(), String> {
    let engine = hub.engine(crate::state::Wait::Background);
    let by = authority::device_actor(person, &device.id, None);
    engine
        .app_access(
            &by,
            "app forget",
            device.id.clone(),
            |_| {
                format!(
                    "forgotten on the device, {}: it can no longer connect",
                    device.name
                )
            },
            || {
                store.remove_device(&device.id).map(|_| ()).map_err(|e| {
                    crate::error::Error::Session {
                        what: e.to_string(),
                    }
                })
            },
        )
        .map_err(|e| e.to_string())?;
    let _ = store.log(
        Some(&device.id),
        Some(person),
        "unpaired",
        Some("forgotten on the device"),
    );
    Ok(())
}

/// The largest file the bridge takes from a plugin.
const MAX_ATTACHMENT_BYTES: u64 = 25 * 1024 * 1024;

/// The most files the bridge takes from one message.
const MAX_ATTACHMENTS: usize = 10;

/// Where, in the bridge's media folder, it copies a message's files before
/// the message is stored with them ([`sweep_incoming`]).
const INCOMING: &str = ".incoming";

/// Where the plugin puts the files the agent sends, under the sandbox
/// home: `.enclos-app/media`, beside its socket
/// (`Layout::agent_app_socket`).
const INBOX: [&str; 2] = [".enclos-app", "media"];

/// Where any process of a sandbox may drop files for the bridge to list to
/// paired devices (ADR 0078): `.enclos-app/artefacts`, beside the
/// plugin's `media` folder.
const ARTEFACTS: [&str; 2] = [".enclos-app", "artefacts"];

/// The sandbox home of an agent's app socket, which is
/// `<sandbox home>/.enclos-app/<agent>.sock`.
fn sandbox_home(socket: &Path) -> PathBuf {
    socket
        .ancestors()
        .nth(2)
        .map(Path::to_owned)
        .unwrap_or_default()
}

/// The plugin's `media` folder, opened from the sandbox home one folder at
/// a time without following a link at any of them: the sandbox may put a
/// link to a host folder in place of `.enclos-app` or `media`, and the
/// bridge, which runs outside the sandbox, must not read or remove what is
/// there.
fn open_inbox(home: &Path) -> Result<OwnedFd, String> {
    let mut dir = open_home(home).map_err(|e| e.to_string())?;
    let mut shown = "~".to_owned();
    for name in INBOX {
        shown = format!("{shown}/{name}");
        dir = open_folder(&dir, name, &shown)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("{shown}: no such folder"))?;
    }
    Ok(dir)
}

/// The files of an agent's message, before it is stored: each copied from
/// the plugin's `media` folder under `home` ([`take_attachment`]), at most
/// [`MAX_ATTACHMENTS`]. One the sandbox made unusable is left out, said on
/// stderr. An error, with no copy left, when the bridge's own side fails:
/// the message is then not stored.
fn take_attachments(
    home: &Path,
    media: &Path,
    agent: &str,
    conversation: &str,
    attachments: &[OutAttachment],
) -> Result<Vec<Taken>, String> {
    if attachments.len() > MAX_ATTACHMENTS {
        eprintln!(
            "enclos app: {agent}: a message carries {} files, the first {MAX_ATTACHMENTS} are taken",
            attachments.len()
        );
    }
    let mut taken: Vec<Taken> = Vec::new();
    for a in attachments.iter().take(MAX_ATTACHMENTS) {
        match take_attachment(home, media, conversation, a) {
            Ok(t) => taken.push(t),
            Err(NotTaken::Refused(why)) => {
                eprintln!("enclos app: {agent}: an attachment is left out: {why}");
            }
            Err(NotTaken::Failed(why)) => {
                for t in &taken {
                    t.discard();
                }
                return Err(format!("cannot take a file of the message: {why}"));
            }
        }
    }
    Ok(taken)
}

/// The bridge's copies of files whose message it was storing when it
/// stopped, left in its media folder's `.incoming`: each moved into the
/// media folder when the message was stored with it, else removed (the
/// plugin sends that message again, with its files). Run as the bridge
/// starts, before any plugin connection.
fn sweep_incoming(store: &Store, media: &Path) {
    let Ok(entries) = std::fs::read_dir(media.join(INCOMING)) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let recorded = match entry.file_name().to_str() {
            Some(id) => store
                .has_attachment(id)
                .map(|has| has.then(|| media.join(id))),
            None => Ok(None),
        };
        let done = match recorded {
            Ok(Some(kept)) => std::fs::rename(&path, kept),
            Ok(None) => std::fs::remove_file(&path),
            // Left for the next start
            Err(e) => Err(std::io::Error::other(e)),
        };
        if let Err(e) = done {
            eprintln!("enclos app: {}: {e}", path.display());
        }
    }
}

/// Why a file of an agent's message was not taken.
#[derive(Debug, PartialEq, Eq)]
enum NotTaken {
    /// The sandbox's doing: a name that is not plain, no such file, a link,
    /// not a regular file, another link to it, more than 25 MiB, a read
    /// that fails. The file is left out, and the message stored without
    /// it: sent again, it would carry the same file.
    Refused(String),
    /// The bridge's own side failed: its media folder, its disk, a new id.
    /// The message is not stored, and the plugin sends it again.
    Failed(String),
}

impl NotTaken {
    /// The same, said of `what`.
    fn of(self, what: &str) -> NotTaken {
        match self {
            NotTaken::Refused(why) => NotTaken::Refused(format!("{what}: {why}")),
            NotTaken::Failed(why) => NotTaken::Failed(format!("{what}: {why}")),
        }
    }
}

/// Removes the plugin's copies of a stored message's files, which it sent
/// again: the bridge stored them with it before, and may have stopped
/// before removing these. A name that is not a plain one of the folder is
/// left alone, as [`take_attachment`] leaves it.
fn release_attachments(home: &Path, attachments: &[OutAttachment]) {
    let Ok(inbox) = open_inbox(home) else { return };
    for a in attachments.iter().take(MAX_ATTACHMENTS) {
        if plain_file_name(&a.file) {
            let _ = rustix::fs::unlinkat(&inbox, a.file.as_str(), rustix::fs::AtFlags::empty());
        }
    }
}

/// A file of an agent's message copied into the bridge's `.incoming`
/// folder: moved into its media folder once the message is stored with it
/// ([`Taken::keep`]), else removed ([`Taken::discard`]). The plugin's copy
/// stays until the message is stored with it: [`Taken::release`].
struct Taken {
    stored: StoredAttachment,
    /// The bridge's copy, in `.incoming`.
    copy: PathBuf,
    /// The plugin's `media` folder, as it was opened.
    inbox: OwnedFd,
    /// The file's name there, and what it was when read.
    file: String,
    read: rustix::fs::Stat,
}

impl Taken {
    /// Moves the bridge's copy into `media`, its message stored with it.
    fn keep(&self, media: &Path) -> std::io::Result<()> {
        std::fs::rename(&self.copy, media.join(&self.stored.id))
    }

    /// Removes the bridge's copy, its message not stored with it.
    fn discard(&self) {
        let _ = std::fs::remove_file(&self.copy);
    }

    /// Removes the plugin's copy, through the folder it was read from, and
    /// only while its name is still the file that was read.
    fn release(&self) {
        use rustix::fs::AtFlags;
        if let Ok(now) =
            rustix::fs::statat(&self.inbox, self.file.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            && (now.st_dev, now.st_ino) == (self.read.st_dev, self.read.st_ino)
        {
            let _ = rustix::fs::unlinkat(&self.inbox, self.file.as_str(), AtFlags::empty());
        }
    }
}

/// Whether `file` is a plain name of the plugin's `media` folder: no
/// folder, no leading dot, only ASCII letters, digits, `.`, `-` and `_`.
fn plain_file_name(file: &str) -> bool {
    !file.is_empty()
        && file.len() <= 200
        && !file.starts_with('.')
        && file
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Copies `source` into the new file `to`, and its size: no more than `max`
/// bytes are copied, and a source found longer leaves no file and is
/// refused, as is a source that cannot be read; writing failing is the
/// bridge's own failure. Either leaves no file.
fn copy_at_most(mut source: impl std::io::Read, to: &Path, max: u64) -> Result<u64, NotTaken> {
    use std::io::{ErrorKind, Write};
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(test)]
    let fault = held_attachments::test_copy_fault(to);
    #[cfg(test)]
    if matches!(fault, Some(held_attachments::CopyFault::Create)) {
        return Err(NotTaken::Failed("synthetic create failure".into()));
    }
    let mut target = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(to)
        .map_err(|e| NotTaken::Failed(e.to_string()))?;
    let mut buffer = vec![0; 64 * 1024];
    let mut size = 0u64;
    let copied = loop {
        let length = buffer
            .len()
            .min(max.saturating_sub(size).saturating_add(1) as usize);
        #[cfg(test)]
        if matches!(fault, Some(held_attachments::CopyFault::ReadAfterPartial)) && size > 0 {
            break Err(NotTaken::Refused("synthetic read failure".into()));
        }
        let read = match source.read(&mut buffer[..length]) {
            Ok(0) => break Ok(size),
            Ok(read) => read,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => break Err(NotTaken::Refused(e.to_string())),
        };
        size += read as u64;
        if size > max {
            break Err(NotTaken::Refused(format!("longer than {max} bytes")));
        }
        #[cfg(test)]
        if matches!(fault, Some(held_attachments::CopyFault::WriteAfterPartial)) {
            let _ = target.write_all(&buffer[..read.min(1)]);
            break Err(NotTaken::Failed("synthetic write failure".into()));
        }
        if let Err(e) = target.write_all(&buffer[..read]) {
            break Err(NotTaken::Failed(e.to_string()));
        }
    };
    drop(target);
    if copied.is_err()
        && let Err(e) = std::fs::remove_file(to)
    {
        return Err(NotTaken::Failed(format!(
            "copy failed and partial file cleanup failed: {e}"
        )));
    }
    copied
}

/// Moves a file the agent sends from the plugin's `media` folder (in the
/// sandbox `home`) into the bridge's own, under a new id. The plugin runs
/// in the sandbox: the folder is opened without following a link
/// ([`open_inbox`]); in it, only a plain file name is taken, opened without
/// following a link and without waiting (a named pipe would block), and
/// only a regular file with no other link to it, of at most
/// [`MAX_ATTACHMENT_BYTES`], copied no further than that limit even while
/// it grows. It is copied into `media`'s `.incoming`, and the plugin's
/// copy stays until [`Taken::release`], once the message is stored with
/// the file. What the sandbox did is [`NotTaken::Refused`], what failed on
/// the bridge's side [`NotTaken::Failed`].
fn take_attachment(
    home: &Path,
    media: &Path,
    conversation: &str,
    a: &OutAttachment,
) -> Result<Taken, NotTaken> {
    take_attachment_into(home, &media.join(INCOMING), conversation, a, false)
}

fn take_attachment_into(
    home: &Path,
    incoming: &Path,
    conversation: &str,
    a: &OutAttachment,
    held: bool,
) -> Result<Taken, NotTaken> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::fs::DirBuilderExt;
    if !plain_file_name(&a.file) {
        if held {
            return Err(NotTaken::Refused("invalid staged name".into()));
        }
        return Err(NotTaken::Refused(format!(
            "{:?} is not a file name of the media folder",
            a.file
        )));
    }
    let inbox = open_inbox(home).map_err(|why| {
        NotTaken::Refused(if held {
            "staging folder unavailable".into()
        } else {
            why
        })
    })?;
    let from = if held {
        "staged file".into()
    } else {
        format!("~/{}/{}", INBOX.join("/"), a.file)
    };
    let fd = rustix::fs::openat(
        &inbox,
        a.file.as_str(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| NotTaken::Refused(format!("{from}: {e}")))?;
    let opened = rustix::fs::fstat(&fd).map_err(|e| NotTaken::Refused(format!("{from}: {e}")))?;
    if !rustix::fs::FileType::from_raw_mode(opened.st_mode).is_file() {
        return Err(NotTaken::Refused(format!("{from} is not a file")));
    }
    // A second link may be one to a host file the sandbox could not read.
    if opened.st_nlink != 1 {
        return Err(NotTaken::Refused(format!("{from} has other links to it")));
    }
    if opened.st_size < 0 || opened.st_size as u64 > MAX_ATTACHMENT_BYTES {
        return Err(NotTaken::Refused(format!("{from} is larger than 25 MiB")));
    }
    let source = std::fs::File::from(fd);
    let mut id = new_id().map_err(|e| NotTaken::Failed(e.to_string()))?;
    if held {
        id.insert_str(0, held_attachments::ID_PREFIX);
    }
    #[cfg(test)]
    if held && held_attachments::test_fail_dir_create(incoming) {
        return Err(NotTaken::Failed(
            "synthetic directory creation failure".into(),
        ));
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(incoming)
        .map_err(|e| {
            NotTaken::Failed(if held {
                e.to_string()
            } else {
                format!("{}: {e}", incoming.display())
            })
        })?;
    let copy = incoming.join(&id);
    // The sandbox may write on while the bridge reads.
    let size = copy_at_most(source, &copy, MAX_ATTACHMENT_BYTES).map_err(|e| match e {
        NotTaken::Refused(_) => e.of(&from),
        NotTaken::Failed(_) if held => e,
        NotTaken::Failed(_) => e.of(&from),
    })?;
    let (mime, name) = if held {
        (attachment_mime(&a.mime), attachment_name(&a.name, "file"))
    } else {
        stored_details(a)
    };
    if mime != a.mime.to_ascii_lowercase() {
        eprintln!(
            "enclos app: {}: its media type ({} bytes) is not a plain one, kept as {mime}",
            a.file,
            a.mime.len()
        );
    }
    if name.chars().count() == MAX_ATTACHMENT_NAME_CHARS
        && a.name.chars().count() > name.chars().count()
    {
        eprintln!(
            "enclos app: {}: its name is cut to {MAX_ATTACHMENT_NAME_CHARS} characters",
            a.file
        );
    }
    let stored = StoredAttachment {
        id,
        conversation: conversation.to_owned(),
        mime,
        name,
        size: size as i64,
    };
    Ok(Taken {
        stored,
        copy,
        inbox,
        file: a.file.clone(),
        read: opened,
    })
}

/// The media type and name an agent's file is stored and shown with, so
/// that its details stay small whatever the plugin sends
/// ([`attachment_mime`], [`attachment_name`]; its file's name when it gives
/// no name left once kept).
fn stored_details(a: &OutAttachment) -> (String, String) {
    (attachment_mime(&a.mime), attachment_name(&a.name, &a.file))
}

/// The bytes of an attachment from `offset`, at most [`ATTACHMENT_CHUNK`],
/// for the owner of its conversation; anyone else, or an unknown id, gets
/// an `error` and nothing of it.
fn send_attachment(
    hub: &Arc<Hub>,
    store: &Store,
    link: &mut Link,
    route: SessionRoute<'_>,
    id: &str,
    offset: u64,
    asked: MessageId,
) -> Result<(), String> {
    use std::io::{Read, Seek, SeekFrom};
    let refuse = |link: &mut Link, why: &str| {
        link.send(ToDevice::Error(enclos_protocol::plugin::ErrorBody {
            of: Some(asked.clone()),
            code: enclos_protocol::plugin::ErrorCode::NotAllowed,
            message: why.to_owned(),
        }))
    };
    let (id, path, expected_size) = if id.starts_with(held_attachments::ID_PREFIX) {
        if !plain_file_name(id) || !link.held_task_attachments {
            return refuse(link, "no such attachment");
        }
        let expected_size = match store.held_attachment_size(id, route.device, route.person) {
            Ok(Some(size)) => size,
            Ok(None) => return refuse(link, "no such attachment"),
            Err(_) => return refuse(link, "could not check attachment access"),
        };
        (
            id.to_owned(),
            held_attachments::directory(hub).join(id),
            Some(expected_size),
        )
    } else {
        let Some(a) = store.attachment(id).map_err(|e| e.to_string())? else {
            return refuse(link, "no such attachment");
        };
        if store
            .owner(&a.conversation)
            .map_err(|e| e.to_string())?
            .as_deref()
            != Some(route.person)
        {
            return refuse(link, "no such attachment");
        }
        let path = hub.media().join(&a.id);
        (a.id, path, None)
    };
    // The id is the bridge's own (a UUID), never a path from a device.
    let Ok(mut file) = std::fs::File::open(path) else {
        return refuse(link, "the attachment's file is gone");
    };
    let Ok(metadata) = file.metadata() else {
        return refuse(link, "the attachment's file could not be read");
    };
    let size = metadata.len();
    if expected_size.is_some_and(|expected| size != expected) {
        return refuse(link, "the attachment's file is incomplete");
    }
    let mut chunk = vec![0; ATTACHMENT_CHUNK.min(size.saturating_sub(offset) as usize)];
    if file
        .seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(&mut chunk))
        .is_err()
    {
        return refuse(link, "the attachment's file could not be read");
    }
    link.send(ToDevice::AttachmentData {
        attachment: id,
        offset,
        size,
        data: encode(&chunk),
    })
}

/// A file as a device sees it.
fn attachment_info(a: StoredAttachment) -> Attachment {
    Attachment {
        id: a.id,
        mime: a.mime,
        name: a.name,
        size: a.size.max(0) as u64,
    }
}

/// How far `person` read `conversation`: kept, and sent to all their
/// devices, so a message read on one is not unread on another. Only the
/// conversation's owner moves it; anyone else changes and learns nothing.
fn read(
    hub: &Hub,
    store: &Store,
    person: &str,
    conversation: &ConversationId,
    seq: i64,
) -> Result<(), String> {
    let id = conversation.as_str();
    if store.owner(id).map_err(|e| e.to_string())?.as_deref() == Some(person)
        && store.mark_read(id, seq).map_err(|e| e.to_string())?
    {
        hub.deliver_conversation(store, person, id);
    }
    Ok(())
}

/// How long the background pass waits before it opens again an agent's
/// plugin connection that ended `failures` times in a row on a message the
/// bridge could not store: not at all the first time, so the message comes
/// again within seconds, then 3 seconds, doubled each time, up to a minute.
/// While the database keeps failing (a full disk), each connection would
/// end within seconds, and each `hello` sends the agent's commands to
/// every device again.
fn reopen_after(failures: u32) -> Duration {
    match failures {
        0 | 1 => Duration::ZERO,
        n => (Duration::from_secs(3) * (1 << (n - 2).min(5))).min(Duration::from_secs(60)),
    }
}

impl Hub {
    /// Ends `agent`'s plugin connection, through `acks` so that it ends
    /// for every clone of it, on a message of its the bridge could not
    /// store (`why`: its database failed). Unacknowledged, the plugin keeps
    /// the message and sends it again after the `hello` of the next
    /// connection, which the background pass opens within seconds, or
    /// later when this happened just before ([`reopen_after`]).
    fn kept_by_plugin(&self, agent: &str, acks: &PluginWriter, why: &str) {
        eprintln!(
            "enclos app: {agent}: a message could not be stored ({why}); its app channel is closed, so the message comes again when it is opened"
        );
        self.ended_unstored(agent);
        acks.shutdown();
    }

    /// Counts one more connection of `agent`'s ended on a message the
    /// bridge could not store.
    fn ended_unstored(&self, agent: &str) {
        let now = std::time::Instant::now();
        let mut unstored = self.unstored.lock().unwrap_or_else(crate::bridge::poisoned);
        let failures = match unstored.get(agent) {
            // In a row: within the longest wait, and the pass after it
            Some((n, at)) if now.duration_since(*at) <= Duration::from_secs(120) => n + 1,
            _ => 1,
        };
        unstored.insert(agent.to_owned(), (failures, now));
    }

    /// Whether the background pass may open `agent`'s plugin connection
    /// again ([`reopen_after`]).
    fn may_reopen(&self, agent: &str) -> bool {
        self.unstored
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .get(agent)
            .is_none_or(|(n, at)| at.elapsed() >= reopen_after(*n))
    }
}

/// Where `agent`'s message for `conversation` is kept: there, when it is
/// one of `agent`'s own; else (a conversation the bridge does not know, or
/// another agent's: the runtime's home channel as it was, or a chat gone)
/// `agent`'s Home, made if need be (ADR 0044), not nowhere. `None` when the
/// conversation is being deleted, or, said on stderr, when Home's id is not
/// one the protocol takes. An error when the store cannot say which: the
/// message is then not acknowledged, and its plugin sends it again.
fn destination(
    store: &Store,
    host: Option<&str>,
    agent: &str,
    conversation: ConversationId,
) -> Result<Option<ConversationId>, String> {
    if store
        .deletion_started(conversation.as_str())
        .map_err(|e| e.to_string())?
    {
        return Ok(None);
    }
    let own = matches!(
        store.conversation_of(conversation.as_str()).map_err(|e| e.to_string())?,
        Some((sandbox, name, _)) if format!("{sandbox}/{name}") == agent
    );
    if own {
        return Ok(Some(conversation));
    }
    let Some(home) = store.home_of(agent).map_err(|e| e.to_string())? else {
        eprintln!(
            "enclos app: {agent}: a message for no conversation of its own is dropped: the agent was forgotten"
        );
        return Ok(None);
    };
    let Ok(home) = ConversationId::new(home).inspect_err(|e| {
        eprintln!(
            "enclos app: {agent}: a message for no conversation of its own is dropped: its Home's id is refused ({e})"
        );
    }) else {
        return Ok(None);
    };
    // A Home not made would hide the message from every device
    // (`Store::since` reads it through its conversation).
    store
        .ensure_home(agent, host.unwrap_or(""), host.is_some())
        .map_err(|e| e.to_string())?;
    Ok(Some(home))
}

/// A conversation for a device: `None` for an id the protocol refuses.
fn conversation_info(store: &Store, c: Conversation) -> Option<ConversationInfo> {
    let members: Vec<String> = store
        .members(&c.id)
        .unwrap_or_default()
        .into_iter()
        .map(|(a, _)| format!("{}/{a}", c.sandbox))
        .collect();
    Some(ConversationInfo {
        home: is_home(&c.id),
        // A group's agent is its sandbox; its members say who is in it.
        agent: if members.is_empty() {
            format!("{}/{}", c.sandbox, c.agent)
        } else {
            c.sandbox.clone()
        },
        usage: store.usage(&c.id).unwrap_or_else(|e| {
            // Sent without: the device keeps the total it has.
            eprintln!("enclos app: the usage of {} could not be read: {e}", c.id);
            None
        }),
        conversation: ConversationId::new(c.id).ok()?,
        title: c.title,
        titled_by: c.titled_by,
        read: c.read,
        archived: c.archived,
        revision: c.revision,
        members,
    })
}

/// Why an archive change was not made.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ArchiveError {
    /// Not one of the person's conversations, said the same way for an
    /// unknown id and another person's, so the answer tells neither apart.
    Refused(String),
    /// The bridge's database failed; what it said stays on the host.
    Storage(String),
}

impl ArchiveError {
    fn storage(e: rusqlite::Error) -> ArchiveError {
        ArchiveError::Storage(e.to_string())
    }

    /// The device's error: a refusal as it is, a storage failure without
    /// the database's own words, which the host's log keeps instead.
    fn body(self, of: MessageId) -> enclos_protocol::plugin::ErrorBody {
        let (code, message) = match self {
            ArchiveError::Refused(message) => {
                (enclos_protocol::plugin::ErrorCode::NotAllowed, message)
            }
            ArchiveError::Storage(detail) => {
                eprintln!("enclos app: an archive change failed: {detail}");
                (
                    enclos_protocol::plugin::ErrorCode::Internal,
                    "The archive state could not be saved. Try again later.".to_owned(),
                )
            }
        };
        enclos_protocol::plugin::ErrorBody {
            of: Some(of),
            code,
            message,
        }
    }
}

/// Archive is bridge metadata, independent of every runtime's session lifecycle.
fn archive_conversation(
    hub: &Hub,
    store: &Store,
    person: &str,
    id: &str,
    archived: bool,
) -> Result<ConversationInfo, ArchiveError> {
    let refused = || ArchiveError::Refused("no such conversation".to_owned());
    if archived
        && is_home(id)
        && store.owner(id).map_err(ArchiveError::storage)?.as_deref() == Some(person)
    {
        return Err(ArchiveError::Refused("Home cannot be archived".into()));
    }
    let changed = store
        .set_archived(id, person, archived)
        .map_err(ArchiveError::storage)?
        .ok_or_else(refused)?;
    if changed {
        hub.deliver_conversation(store, person, id);
    }
    store
        .conversation_info(id)
        .map_err(ArchiveError::storage)?
        .and_then(|c| conversation_info(store, c))
        .ok_or_else(refused)
}

/// A group's sandbox and its members' handles, in its order; none for a
/// conversation that is not a group; an error when the store cannot say.
fn group_of(store: &Store, id: &str) -> rusqlite::Result<Option<(String, Vec<String>)>> {
    let members = store.members(id)?;
    if members.is_empty() {
        return Ok(None);
    }
    let Some((sandbox, _, _)) = store.conversation_of(id)? else {
        return Ok(None);
    };
    Ok(Some((
        sandbox,
        members.into_iter().map(|(a, _)| a).collect(),
    )))
}

/// A message's `agent` for a device: the conversation's agent, a group
/// member's `sandbox/agent` for what it said, and the group's sandbox for
/// the person's message in a group.
fn message_agent(store: &Store, conversation: &str, from: &From) -> String {
    match (store.conversation_of(conversation), from) {
        (Ok(Some((s, _, _))), From::Member(m)) => format!("{s}/{m}"),
        (Ok(Some((s, a, _))), _) if a.is_empty() => s,
        (Ok(Some((s, a, _))), _) => format!("{s}/{a}"),
        _ => String::new(),
    }
}

/// The person names one of their conversations (or clears its name): stored,
/// sent to their devices, and passed to the agent's plugin, so the runtime
/// keeps the name and names it no more. A plugin that cannot be reached
/// changes nothing: the bridge's name is the one the app shows. The name is
/// cut and cleaned as [`conversation_title`] says, wherever it goes.
fn rename(
    hub: &Arc<Hub>,
    store: &Store,
    person: &str,
    conversation: &ConversationId,
    title: &str,
) -> Result<(), String> {
    let Some((sandbox, agent, owner)) = store
        .conversation_of(conversation.as_str())
        .map_err(|e| e.to_string())?
    else {
        return Ok(());
    };
    // Home is named Home, so the runtime's names do not replace it (ADR
    // 0044): clearing its name would let them
    if owner != person || is_home(conversation.as_str()) {
        return Ok(());
    }
    if !store
        .name(conversation.as_str(), title, BY_PERSON)
        .map_err(|e| e.to_string())?
    {
        return Ok(());
    }
    hub.deliver_conversation(store, person, conversation.as_str());
    let name = format!("{sandbox}/{agent}");
    if hub.plugin(&name).is_ok() {
        // Written outside the plugins lock, as in forward
        let out = {
            let plugins = hub.plugins.lock().unwrap_or_else(crate::bridge::poisoned);
            plugins.get(&name).map(|plugin| Arc::clone(&plugin.out))
        };
        if let Some(out) = out {
            let _ = out
                .lock()
                .unwrap_or_else(crate::bridge::poisoned)
                .writer
                .send(FromBridge::Rename {
                    conversation: conversation.clone(),
                    title: conversation_title(title),
                });
        }
    }
    Ok(())
}

/// Whether a message's send waits for a restarting agent's channel (#376).
#[derive(Clone, Copy, PartialEq, Eq)]
enum SendWait {
    /// A conversation message: up to [`RESTART_WAIT`] for the channel of an
    /// agent whose sandbox is recorded running and whose channel answered in
    /// this bridge run (D1).
    ForRestart,
    /// Not at all: a held task's answer goes as it did before #376 (A10), and
    /// its own silence is the person's answer.
    Never,
}

/// What the bridge answered before #376 for a message it kept but could not
/// give to the agent: byte-identical, whatever the failure.
fn kept(why: &str) -> String {
    format!("{why}: the message is kept, and goes to the agent once it can be reached")
}

/// A person's message: stored once, echoed to the person's devices with
/// its place in the order, and given to the agent's plugin, now or once it
/// can be reached. What to answer the device, if anything.
fn send(
    hub: &Arc<Hub>,
    store: &Store,
    device: &Device,
    conversation: &ConversationId,
    id: MessageId,
    text: String,
    waits: SendWait,
) -> Result<Option<ToDevice>, String> {
    send_written(
        hub,
        store,
        device,
        conversation,
        id,
        text,
        waits,
        Wrote::Person,
    )
}

/// Who wrote the text of a message a device sends.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Wrote {
    /// The person, in the app.
    Person,
    /// The bridge, for the person: a held task's answer, composed around
    /// the task's title and question, which the agent wrote. Sent as the
    /// person's message, and never signed as their own words.
    Bridge,
    /// The person, to be answered aloud: a spoken turn whose words need no
    /// transcription (ADR 0085, proposed). Only for one agent whose plugin
    /// names `voice`; never signed. The voice conversation it is a turn of.
    Spoken(Option<VoiceConversation>),
    /// The app, for the person: the request for the summary of a voice
    /// conversation that ended. Taken and refused as a spoken turn is, and
    /// answered in writing.
    Summary(Option<VoiceConversation>),
}

/// [`send`], saying who wrote `text`.
#[allow(clippy::too_many_arguments)]
fn send_written(
    hub: &Arc<Hub>,
    store: &Store,
    device: &Device,
    conversation: &ConversationId,
    id: MessageId,
    text: String,
    waits: SendWait,
    wrote: Wrote,
) -> Result<Option<ToDevice>, String> {
    let person = device.person.as_str();
    let (spoken, voice) = match &wrote {
        Wrote::Person | Wrote::Bridge => (false, None),
        Wrote::Spoken(voice) => (true, voice.clone()),
        Wrote::Summary(voice) => (false, voice.clone()),
    };
    if store
        .deletion_started(conversation.as_str())
        .map_err(|e| e.to_string())?
    {
        if store
            .deletion_owner(conversation.as_str())
            .map_err(|e| e.to_string())?
            .as_deref()
            != Some(person)
        {
            return Ok(None);
        }
        return Ok(Some(ToDevice::Error(ErrorBody {
            of: Some(id),
            code: ErrorCode::Conflict,
            message: "This conversation is being deleted. Retry Delete to finish.".into(),
        })));
    }
    let Some((sandbox, agent, owner)) = store
        .conversation_of(conversation.as_str())
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    if owner != person {
        return Ok(None);
    }
    // Only a person shown the agent talks to it (`Hub::sees_agent`); in a
    // group, each of its members. A conversation started before the rule
    // stays its owner's to read, and takes no more messages.
    let mut to: Vec<String> = store
        .members(conversation.as_str())
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|(member, _)| format!("{sandbox}/{member}"))
        .collect();
    if to.is_empty() {
        to.push(format!("{sandbox}/{agent}"));
    }
    let host = store.host_person().map_err(|e| e.to_string())?;
    if !to
        .iter()
        .all(|agent| hub.may_talk_to_with_host(host.as_deref(), person, agent))
    {
        return Ok(Some(ToDevice::Error(ErrorBody {
            of: Some(id),
            code: ErrorCode::NotAllowed,
            message: "This agent is not shared with you.".into(),
        })));
    }
    // A runtime reads some commands as deciding or skipping its approvals,
    // from whoever it is told speaks; and a message carries no proof of who
    // sent it that the plugin could check. So no one's is passed on: a
    // runtime approval is decided with the app's buttons, whose decision
    // the bridge signs (ADR 0060). Which commands is each runtime's adapter
    // to say; in a group, any member's.
    if to
        .iter()
        .any(|agent| crate::runtime::commands::typed_approval(&hub.runtime_of(agent), &text))
    {
        return Ok(Some(ToDevice::Error(ErrorBody {
            of: Some(id),
            code: ErrorCode::NotAllowed,
            message: "Runtime approvals are decided with the app's buttons, not typed commands."
                .into(),
        })));
    }
    let group = group_of(store, conversation.as_str())
        .map_err(|e| e.to_string())?
        .is_some();
    let name = format!("{sandbox}/{agent}");
    if spoken || voice.is_some() {
        let refused = |code, message: &str| {
            Ok(Some(ToDevice::Error(ErrorBody {
                of: Some(id.clone()),
                code,
                message: message.to_owned(),
            })))
        };
        if group {
            let why = "A spoken turn goes to one agent, not to a group.";
            return refused(ErrorCode::NotAllowed, why);
        }
        if text.is_empty() {
            return refused(ErrorCode::BadMessage, "a spoken message.send has a text");
        }
        // Nothing is stored for a plugin that takes no spoken turn, or
        // that cannot be asked now: the device says so and sends again.
        // One sent again was stored the first time, and is not refused as
        // new: "nothing was sent" would have the device send it twice.
        let sent_before = store
            .has_origin(&format!("{}/{}", device.id, id.as_str()))
            .map_err(|e| e.to_string())?;
        if !sent_before {
            if let Err(failure) = hub.open_plugin(&name, plugin::HELLO_TIMEOUT) {
                let why = format!(
                    "{}: nothing was sent; send it again once the agent can be reached",
                    failure.why
                );
                return refused(ErrorCode::AgentUnavailable, &why);
            }
            if !incoming::takes_voice(hub, &name) {
                return refused(ErrorCode::Unsupported, incoming::NO_VOICE);
            }
        }
    }
    let echo = ConversationMessage {
        heard: None,
        voice: voice.clone(),
        spoken,
        suggested_replies: Vec::new(),
        question: None,
        held_task: None,
        task_event: None,
        routine: None,
        conversation: conversation.clone(),
        // A group is its sandbox's
        agent: if group { sandbox } else { name.clone() },
        from: person.to_owned(),
        text,
        kind: "message".to_owned(),
        time: now(),
        seq: 0,
        attachments: Vec::new(),
    };
    // The app refuses one this long before it is sent (`docs/protocol.md`,
    // Framing): its echo would not fit in one message
    if split_text(&echo).len() > 1 {
        return Ok(Some(ToDevice::Error(ErrorBody {
            of: Some(id),
            code: ErrorCode::BadMessage,
            message: "longer than one message on the device leg holds".to_owned(),
        })));
    }
    let origin = format!("{}/{}", device.id, id.as_str());
    let stored_as = new_id().map_err(|e| e.to_string())?;
    if group {
        // Sent again: stored, and said in the group, the first time only
        if let Added::New(seq) = store
            .add_to_group(
                &origin,
                &stored_as,
                conversation.as_str(),
                person,
                &echo.text,
            )
            .map_err(|e| e.to_string())?
        {
            let text = echo.text.clone();
            hub.deliver(
                person,
                ToDevice::Message(ConversationMessage {
                    suggested_replies: Vec::new(),
                    seq,
                    ..echo
                }),
            );
            hub.group_said(store, conversation.as_str(), seq, &text);
        }
        return Ok(None);
    }
    // Sent again (the device did not hear back): stored the first time,
    // and given to the agent once, by its first id
    let added = match wrote {
        Wrote::Person => store.add_from_device(
            &origin,
            &stored_as,
            conversation.as_str(),
            person,
            &echo.text,
        ),
        Wrote::Bridge => store.add_composed_from_device(
            &origin,
            &stored_as,
            conversation.as_str(),
            person,
            &echo.text,
        ),
        Wrote::Spoken(_) => store.add_spoken_from_device(
            &origin,
            &stored_as,
            conversation.as_str(),
            person,
            &echo.text,
            voice.as_ref(),
        ),
        Wrote::Summary(_) => store.add_summary_request(
            &origin,
            &stored_as,
            conversation.as_str(),
            person,
            &echo.text,
            voice.as_ref(),
        ),
    };
    let added = added.map_err(|e| e.to_string())?;
    if spoken {
        hub.tell_stored(store, &origin)?;
    }
    if let Added::New(seq) = added {
        hub.deliver(
            person,
            ToDevice::Message(ConversationMessage {
                suggested_replies: Vec::new(),
                seq,
                ..echo
            }),
        );
    }
    let failure = match hub.forward_within(store, &name, plugin::HELLO_TIMEOUT) {
        Ok(()) => return Ok(None),
        Err(failure) => failure,
    };
    let message = if waits == SendWait::Never {
        kept(&failure.why)
    } else {
        match hub.hold_for_restart(store, &name, &failure, Attempt::Message) {
            Hold::Answered => return Ok(None),
            Hold::Stopped => STOPPED.to_owned(),
            Hold::Restarting => RESTARTING.to_owned(),
            Hold::Fallback(why) => kept(&why),
        }
    };
    Ok(Some(ToDevice::Error(ErrorBody {
        of: Some(id),
        code: ErrorCode::AgentUnavailable,
        message,
    })))
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn host_update_capability_for_journal(layout: &crate::layout::Layout) -> bool {
    use connection_end_tests::{PERSON, bridge, paired};

    // Keep the pairing store separate from the recovery fixture's databases.
    let folder = tempfile::tempdir().unwrap();
    let bridge = bridge(folder.path());
    let phone = paired(&bridge, "n-pixel");
    let store = Store::open(&bridge.store).unwrap();
    store.set_host(PERSON).unwrap();
    let device = store.device(&phone.id).unwrap().unwrap();
    bridge
        .hub
        .can_update(&store, &device, PERSON, crate::layout::Os::Linux, || {
            host_update_requests::ready_with(layout, || true)
        })
}

#[cfg(test)]
mod connection_end_tests {
    use super::*;
    use enclos_protocol::device::decode_to_device;
    use enclos_protocol::noise::{Initiator, generate_keypair};
    use enclos_protocol::plugin::ToolPhase;
    use enclos_protocol::plugin::decode_from_bridge;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use tungstenite::client::IntoClientRequest;

    pub(super) const PERSON: &str = "victor@example.com";
    const TOKEN: &str = "t0ken";

    #[path = "../../artefacts_tests.rs"]
    mod artefacts_tests;
    mod host_update_tests;
    mod incoming_tests;
    mod restart_tests;
    mod runtime_update_tests;
    mod spoken_tests;

    /// A bridge on a free port of the loopback, serving `lab/main`, whose
    /// plugin listens at `<folder>/main.sock`, with the transport's WhoIs
    /// answering `node`.
    pub(super) struct Bridge {
        pub(super) hub: Arc<Hub>,
        port: u16,
        public: Vec<u8>,
        pub(super) store: PathBuf,
        socket: PathBuf,
        /// The node `whois` names.
        node: Arc<Mutex<String>>,
        /// The login `whois` names.
        pub(super) whois_login: Arc<Mutex<String>>,
    }

    /// A bridge configured with an optional pausing seam for wire tests.
    pub(super) fn bridge_with_pausing(folder: &Path, pausing: Option<Arc<dyn Pausing>>) -> Bridge {
        let keys = generate_keypair().unwrap();
        let node = Arc::new(Mutex::new("n-pixel".to_owned()));
        let whois_login = Arc::new(Mutex::new(PERSON.to_owned()));
        let (answer, login) = (Arc::clone(&node), Arc::clone(&whois_login));
        let whois: Whois = Arc::new(move |address: &str| {
            assert_eq!(address, "100.64.0.9");
            Ok(Caller {
                login: login.lock().unwrap().clone(),
                node_id: answer.lock().unwrap().clone(),
                node: "pixel".to_owned(),
            })
        });
        let socket = folder.join("main.sock");
        let store = folder.join("app.db");
        let mut hub = Hub::new(
            Transport::Tailscale,
            whois,
            store.clone(),
            crate::layout::Layout::at(folder.join("enclos")),
            keys.private.to_vec(),
            Vec::new(),
            None,
            SILENCE,
        );
        if let Some(pausing) = pausing {
            hub = hub.with_pausing(pausing);
        }
        let hub = Arc::new(hub);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let served = Arc::clone(&hub);
        std::thread::spawn(move || serve_on(listener, served, Duration::from_secs(60)));
        Bridge {
            hub,
            port,
            public: keys.public,
            store,
            socket,
            node,
            whois_login,
        }
    }

    pub(super) fn bridge(folder: &Path) -> Bridge {
        bridge_with(folder, SILENCE)
    }

    fn bridge_with(folder: &Path, silence: Duration) -> Bridge {
        bridge_serving(
            folder,
            silence,
            Host::new(
                crate::layout::Layout::at(folder.join("enclos")),
                "/unused/enclos".into(),
            ),
        )
    }

    /// As [`bridge`], with `restart_wait` for the channel of a restarting
    /// agent (#376), so that a test need not wait the whole [`RESTART_WAIT`].
    fn bridge_restarting(folder: &Path, restart_wait: Duration) -> Bridge {
        let main = vec![AgentEndpoint {
            name: "lab/main".to_owned(),
            runtime: "hermes".to_owned(),
            socket: folder.join("main.sock"),
            token: TOKEN.to_owned(),
        }];
        let provisioning = Host::new(
            crate::layout::Layout::at(folder.join("enclos")),
            "/unused/enclos".into(),
        );
        bridge_keyed_with_wait(
            folder,
            SILENCE,
            provisioning,
            main,
            None,
            None,
            restart_wait,
        )
    }

    fn bridge_serving(folder: &Path, silence: Duration, provisioning: Host) -> Bridge {
        let main = vec![AgentEndpoint {
            name: "lab/main".to_owned(),
            runtime: "hermes".to_owned(),
            socket: folder.join("main.sock"),
            token: TOKEN.to_owned(),
        }];
        bridge_built(folder, silence, provisioning, main, None)
    }

    /// A bridge serving `agents`, then as `watch` reads them again.
    fn bridge_built(
        folder: &Path,
        silence: Duration,
        provisioning: Host,
        agents: Vec<AgentEndpoint>,
        watch: Option<AgentWatch>,
    ) -> Bridge {
        bridge_keyed(folder, silence, provisioning, agents, watch, None)
    }

    /// As [`bridge_built`], signing the host's person's messages with
    /// `approval_key` when there is one (ADR 0077).
    fn bridge_keyed(
        folder: &Path,
        silence: Duration,
        provisioning: Host,
        agents: Vec<AgentEndpoint>,
        watch: Option<AgentWatch>,
        approval_key: Option<enclos_protocol::decision::DecisionKey>,
    ) -> Bridge {
        bridge_keyed_with_wait(
            folder,
            silence,
            provisioning,
            agents,
            watch,
            approval_key,
            RESTART_WAIT,
        )
    }

    fn bridge_keyed_with_wait(
        folder: &Path,
        silence: Duration,
        provisioning: Host,
        agents: Vec<AgentEndpoint>,
        watch: Option<AgentWatch>,
        approval_key: Option<enclos_protocol::decision::DecisionKey>,
        restart_wait: Duration,
    ) -> Bridge {
        let keys = generate_keypair().unwrap();
        let node = Arc::new(Mutex::new("n-pixel".to_owned()));
        let whois_login = Arc::new(Mutex::new(PERSON.to_owned()));
        let (answer, login) = (Arc::clone(&node), Arc::clone(&whois_login));
        let whois: Whois = Arc::new(move |address: &str| {
            assert_eq!(address, "100.64.0.9");
            Ok(Caller {
                login: login.lock().unwrap().clone(),
                node_id: answer.lock().unwrap().clone(),
                node: "pixel".to_owned(),
            })
        });
        let socket = folder.join("main.sock");
        let store = folder.join("app.db");
        let mut hub = Hub::new(
            Transport::Tailscale,
            whois,
            store.clone(),
            crate::layout::Layout::at(folder.join("enclos")),
            keys.private.to_vec(),
            agents,
            None,
            silence,
        )
        .with_provisioning(provisioning)
        .with_restart_wait(restart_wait);
        if let Some(watch) = watch {
            hub = hub.with_agent_watch(watch);
        }
        if let Some(key) = approval_key {
            hub = hub.with_approval_key(key);
        }
        let hub = Arc::new(hub);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_hub = Arc::clone(&hub);
        std::thread::spawn(move || serve_on(listener, server_hub, Duration::from_millis(100)));
        Bridge {
            hub,
            port,
            public: keys.public,
            store,
            socket,
            node,
            whois_login,
        }
    }

    /// A paired device, as the store keeps it, and its private keys.
    pub(super) struct Phone {
        pub(super) id: String,
        noise_private: Vec<u8>,
        signing: SigningKey,
    }

    pub(super) fn paired(bridge: &Bridge, node: &str) -> Phone {
        paired_as(bridge, node, PERSON)
    }

    /// A device paired for `person`.
    pub(super) fn paired_as(bridge: &Bridge, node: &str, person: &str) -> Phone {
        let noise = generate_keypair().unwrap();
        let signing = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let id = new_id().unwrap();
        Store::open(&bridge.store)
            .unwrap()
            .add_device(&Device {
                id: id.clone(),
                name: "Pixel".to_owned(),
                person: person.to_owned(),
                noise_key: noise.public,
                device_key: signing
                    .verifying_key()
                    .to_sec1_point(false)
                    .as_ref()
                    .to_vec(),
                push_key: vec![0; 32],
                push_token: None,
                paired: now(),
                seen: None,
                node: Some(node.to_owned()),
            })
            .unwrap();
        Phone {
            id,
            noise_private: noise.private.to_vec(),
            signing,
        }
    }

    /// The device's side of one connection.
    pub(super) struct PhoneLink {
        socket: WebSocket<TcpStream>,
        session: Session,
    }

    impl PhoneLink {
        pub(super) fn send(&mut self, id: &str, body: FromDevice) {
            let plain = encode_line(&Envelope::new(MessageId::new(id).unwrap(), body));
            let sealed = self.session.encrypt(&plain).unwrap();
            self.socket.send(Message::Binary(sealed.into())).unwrap();
        }

        /// `bytes`, sealed as they are: a message the bridge may not be
        /// able to read.
        pub(super) fn send_raw(&mut self, bytes: &[u8]) {
            let sealed = self.session.encrypt(bytes).unwrap();
            self.socket.send(Message::Binary(sealed.into())).unwrap();
        }

        /// The next message, `None` once the bridge closed the connection.
        /// A conversation's details (`conversation`, sent when one starts
        /// or is named) are passed over: these tests are about messages.
        pub(super) fn receive(&mut self) -> Option<ToDevice> {
            loop {
                match self.receive_any()? {
                    ToDevice::Conversation(_) => continue,
                    body => return Some(body),
                }
            }
        }

        /// The next message, conversations' details included.
        fn receive_any(&mut self) -> Option<ToDevice> {
            self.receive_any_with_timeout_message("nothing from the bridge in time")
        }

        fn receive_any_with_timeout_message(&mut self, timeout_message: &str) -> Option<ToDevice> {
            loop {
                match self.socket.read() {
                    Ok(Message::Binary(bytes)) => {
                        let plain = self.session.decrypt(&bytes).unwrap();
                        return Some(decode_to_device(&plain).unwrap().body);
                    }
                    Ok(Message::Close(_)) => return None,
                    Ok(_) => {}
                    Err(tungstenite::Error::Io(e))
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        panic!("{timeout_message}")
                    }
                    Err(_) => return None,
                }
            }
        }
    }

    /// A WebSocket to the bridge, with the headers `tailscale serve` adds
    /// for `login`.
    fn websocket(bridge: &Bridge, login: &str) -> WebSocket<TcpStream> {
        let stream = TcpStream::connect(("127.0.0.1", bridge.port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = format!("ws://127.0.0.1:{}/", bridge.port)
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("Tailscale-User-Login", login.parse().unwrap());
        request
            .headers_mut()
            .insert("X-Forwarded-For", "100.64.0.9".parse().unwrap());
        tungstenite::client(request, stream).unwrap().0
    }

    /// The Noise handshake as `login`, with the device's static key; `None`
    /// when the bridge closes the connection before answering.
    fn handshake(bridge: &Bridge, noise_private: &[u8], login: &str) -> Option<PhoneLink> {
        let mut socket = websocket(bridge, login);
        let mut initiator = Initiator::new(noise_private, &bridge.public).unwrap();
        socket
            .send(Message::Binary(initiator.hello().unwrap().into()))
            .ok()?;
        let answer = binary(
            &mut socket,
            std::time::Instant::now() + Duration::from_secs(5),
        )
        .ok()?;
        let session = initiator.finish(&answer).unwrap();
        Some(PhoneLink { socket, session })
    }

    /// Connects through the transport's headers and authenticates; the
    /// bridge's first answer, `authenticated` or `None` when it refused.
    fn connect(bridge: &Bridge, phone: &Phone) -> (PhoneLink, Option<ToDevice>) {
        connect_as(bridge, phone, PERSON)
    }

    fn connect_as(bridge: &Bridge, phone: &Phone, login: &str) -> (PhoneLink, Option<ToDevice>) {
        connect_with(bridge, phone, login, Vec::new())
    }

    /// As [`connect_as`], the device's `auth` naming `capabilities`.
    pub(super) fn connect_with(
        bridge: &Bridge,
        phone: &Phone,
        login: &str,
        capabilities: Vec<Capability>,
    ) -> (PhoneLink, Option<ToDevice>) {
        let mut device = handshake(bridge, &phone.noise_private, login).expect("no handshake");
        let signature: Signature = phone
            .signing
            .sign(&Signed::Auth.message(device.session.handshake_hash()));
        device.send(
            "auth-1",
            FromDevice::Auth {
                device: phone.id.clone(),
                sig: encode(signature.to_der().as_bytes()),
                capabilities,
            },
        );
        let first = device.receive();
        (device, first)
    }

    /// A stand-in plugin at `socket`: answers each bridge's hello, keeps
    /// every message it gets as `(id, text)`, and acknowledges it. To
    /// `long`, the agent answers with 150,000 characters.
    fn plugin(socket: &Path) -> Arc<Mutex<Vec<(String, String)>>> {
        let listener = UnixListener::bind(socket).unwrap();
        let got = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&got);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let stream = stream.unwrap();
                let mut out = stream.try_clone().unwrap();
                let mut lines = BufReader::new(stream);
                let mut answer = |body: FromPlugin| {
                    let id = MessageId::new(new_id().unwrap()).unwrap();
                    out.write_all(&encode_line(&Envelope::new(id, body)))
                        .unwrap();
                };
                let mut line = Vec::new();
                while lines.read_until(b'\n', &mut line).unwrap_or(0) > 0 {
                    let message = decode_from_bridge(&line).unwrap();
                    line.clear();
                    match message.body {
                        FromBridge::Hello { .. } => answer(FromPlugin::Hello {
                            runtime: "hermes".into(),
                            agent: "main".into(),
                            capabilities: vec![],
                        }),
                        FromBridge::MessageIn {
                            text, conversation, ..
                        } => {
                            let long = text == "long";
                            kept.lock()
                                .unwrap()
                                .push((message.id.as_str().to_owned(), text));
                            answer(FromPlugin::Ack { of: message.id });
                            if long {
                                answer(FromPlugin::MessageOut {
                                    spoken: false,
                                    suggested_replies: Vec::new(),
                                    conversation,
                                    text: "é".repeat(150_000),
                                    kind: OutKind::Reply,
                                    reply_to: None,
                                    attachments: vec![],
                                    task_event: None,
                                    routine: None,
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
        });
        got
    }

    #[test]
    fn only_the_host_person_can_open_a_board_for_the_current_held_task() {
        use enclos_protocol::HeldTaskId;
        use enclos_protocol::held_task::HeldTask;

        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        store
            .conversation("owned-board", "lab", "main", PERSON)
            .unwrap();
        let task: HeldTask = serde_json::from_value(serde_json::json!({
            "task": "review/t_one", "title": "Review", "reason": "Decide",
            "since": 1, "revision": "e:1", "resume": "Open the board", "resumable": false
        }))
        .unwrap();
        store
            .report_held_tasks("lab/main", "owned-board", std::slice::from_ref(&task))
            .unwrap();
        let revision = store
            .held_task("lab/main", "review/t_one")
            .unwrap()
            .unwrap()
            .info
            .revision;
        let request = |revision| FromDevice::HeldTaskBoard {
            agent: "lab/main".into(),
            task: HeldTaskId::new("review/t_one").unwrap(),
            revision,
        };

        let phone = paired(&bridge, "n-pixel");
        let (mut device, auth) = connect(&bridge, &phone);
        assert!(
            matches!(auth, Some(ToDevice::Authenticated { capabilities, .. }) if capabilities.iter().any(|c| c == enclos_protocol::device::HELD_TASK_BOARD))
        );
        device.send("board-stale", request(revision + 1));
        assert_eq!(
            error_of(device.receive()),
            (ErrorCode::Conflict, Some("board-stale".into()))
        );
        device.send("board-current", request(revision));
        assert!(
            matches!(device.receive(), Some(ToDevice::HeldTaskBoardLink { of, path })
            if of.as_str() == "board-current" && path.starts_with("/task-board/open#"))
        );

        let other = "guest@example.com";
        *bridge.whois_login.lock().unwrap() = other.into();
        let guest = paired_as(&bridge, "n-pixel", other);
        let (mut guest, auth) = connect_as(&bridge, &guest, other);
        assert!(
            matches!(auth, Some(ToDevice::Authenticated { capabilities, .. }) if !capabilities.iter().any(|c| c == enclos_protocol::device::HELD_TASK_BOARD))
        );
        guest.send("board-guest", request(revision));
        assert_eq!(
            error_of(guest.receive()),
            (ErrorCode::NotAllowed, Some("board-guest".into()))
        );
    }

    #[test]
    fn a_device_gets_task_lines_only_when_its_auth_names_task_events() {
        use enclos_protocol::task_event::{TaskEvent, TaskEventKind};

        const PING: &str = "⏸ [enclos-org] @reviewer Kanban t_1 blocked: Which store?";
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let store = Store::open(&bridge.store).unwrap();
        store.conversation("c-1", "lab", "main", PERSON).unwrap();
        let event = TaskEvent {
            task: "t_1".into(),
            title: "S2a".into(),
            assignee: Some("lab/reviewer".into()),
            event: TaskEventKind::Blocked,
            state: None,
        };
        // Kept before the devices connect: they get it at sync.
        let seq = store
            .add_agent_pieces(
                &[("m-1".to_owned(), PING.to_owned())],
                "c-1",
                &From::Agent,
                "task_event",
                &[],
                &[],
                Some(&event),
                None,
                None,
                false,
            )
            .unwrap()
            .unwrap()[0];
        let next_message = |device: &mut PhoneLink| loop {
            if let ToDevice::Message(m) = device.receive().expect("the bridge closed") {
                return m;
            }
        };
        let newer = paired(&bridge, "n-pixel");
        let older = paired(&bridge, "n-pixel");
        let (mut drawing, auth) =
            connect_with(&bridge, &newer, PERSON, vec![Capability::TaskEvents]);
        assert!(matches!(auth, Some(ToDevice::Authenticated { .. })));
        let (mut plain, auth) = connect_with(&bridge, &older, PERSON, Vec::new());
        assert!(matches!(auth, Some(ToDevice::Authenticated { .. })));
        for device in [&mut drawing, &mut plain] {
            device.send(
                "sync",
                FromDevice::Sync {
                    since: 0,
                    open_items: false,
                },
            );
        }
        let synced = next_message(&mut drawing);
        assert_eq!(
            (synced.seq, synced.kind.as_str(), synced.task_event.as_ref()),
            (seq, "task_event", Some(&event))
        );
        let synced = next_message(&mut plain);
        assert_eq!(
            (
                synced.seq,
                synced.kind.as_str(),
                synced.task_event,
                synced.text.as_str()
            ),
            (seq, "notify", None, PING)
        );
        // Live, the same: stored, then passed to the person's devices.
        let live = store
            .add_agent_pieces(
                &[("m-2".to_owned(), PING.to_owned())],
                "c-1",
                &From::Agent,
                "task_event",
                &[],
                &[],
                Some(&event),
                None,
                None,
                false,
            )
            .unwrap()
            .unwrap()[0];
        let [.., line] = &store.messages_after("c-1", 0).unwrap()[..] else {
            panic!("no message");
        };
        bridge
            .hub
            .deliver(PERSON, message_frame(&store, line.clone()).unwrap());
        let got = next_message(&mut drawing);
        assert_eq!(
            (got.seq, got.kind.as_str(), got.task_event.as_ref()),
            (live, "task_event", Some(&event))
        );
        let got = next_message(&mut plain);
        assert_eq!(
            (got.seq, got.kind.as_str(), got.task_event),
            (live, "notify", None)
        );
    }

    #[test]
    fn authentication_clears_the_previous_connections_open_items_subscription() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let (mut first, auth) = connect(&bridge, &phone);
        assert!(matches!(auth, Some(ToDevice::Authenticated { .. })));
        first.send(
            "subscribe",
            FromDevice::Sync {
                since: 0,
                open_items: true,
            },
        );
        loop {
            if matches!(first.receive(), Some(ToDevice::Synced { .. })) {
                break;
            }
        }
        assert!(
            bridge
                .hub
                .open_item_devices
                .lock()
                .unwrap()
                .contains(&phone.id)
        );
        first.socket.close(None).unwrap();
        let (_next, auth) = connect(&bridge, &phone);
        assert!(matches!(auth, Some(ToDevice::Authenticated { .. })));
        assert!(
            !bridge
                .hub
                .open_item_devices
                .lock()
                .unwrap()
                .contains(&phone.id)
        );
    }

    #[test]
    fn publishing_a_question_preserves_live_updates_and_reconnect_sync() {
        use enclos_protocol::QuestionId;
        use enclos_protocol::question::QuestionDefinition;

        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.conversation("owned", "lab", "main", PERSON).unwrap();

        let sync = |device: &mut PhoneLink| {
            device.send(
                "sync-questions",
                FromDevice::Sync {
                    since: 0,
                    open_items: true,
                },
            );
            let mut saw_question = false;
            loop {
                match device.receive().expect("the bridge closed during sync") {
                    ToDevice::OpenItems { items, .. } => {
                        saw_question |= items.iter().any(|item| item.id == "live-question");
                    }
                    ToDevice::Synced { .. } => return saw_question,
                    _ => {}
                }
            }
        };
        let (mut device, auth) = connect(&bridge, &phone);
        assert!(matches!(auth, Some(ToDevice::Authenticated { .. })));
        assert!(!sync(&mut device));

        let hub = Arc::clone(&bridge.hub);
        let publishing = std::thread::spawn(move || {
            let origin = questions::Origin {
                agent: "lab/main",
                connection: "test-plugin",
            };
            hub.question_connected(None, origin, &[Capability::Questions]);
            hub.question_ask(
                &hub.store().unwrap(),
                origin,
                &ConversationId::new("owned").unwrap(),
                &QuestionDefinition {
                    id: QuestionId::new("live-question").unwrap(),
                    text: "Continue the review?".into(),
                    choices: vec!["Continue".into(), "Pause".into()],
                    multiple: false,
                    approval: None,
                },
                &MessageId::new("ask-live-question").unwrap(),
            )
        });
        loop {
            if let ToDevice::OpenItems { items, .. } = device
                .receive_any_with_timeout_message(
                    "no live open-items snapshot within the read timeout",
                )
                .expect("the connection ended before the live open-items snapshot")
            {
                assert!(items.iter().any(|item| item.id == "live-question"));
                break;
            }
        }
        publishing.join().unwrap().unwrap();

        device.socket.close(None).unwrap();
        let (mut reconnected, auth) = connect(&bridge, &phone);
        assert!(matches!(auth, Some(ToDevice::Authenticated { .. })));
        assert!(sync(&mut reconnected));
    }

    #[test]
    fn provisioning_capability_follows_confirmed_host_and_transfer_on_existing_connection() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.set_host("another@example.com").unwrap();
        let (_, first) = connect(&bridge, &phone);
        assert!(
            // Usage only: the person reads their own conversations' usage.
            matches!(first, Some(ToDevice::Authenticated { capabilities, .. }) if !capabilities.iter().any(|c| c == "sandboxes" || c == "audit"))
        );
        store.set_host(PERSON).unwrap();
        let (mut device, first) = connect(&bridge, &phone);
        assert!(
            matches!(first, Some(ToDevice::Authenticated { capabilities, .. }) if capabilities.contains(&"sandboxes".into()) && capabilities.contains(&"audit".into()))
        );
        device.send("catalog", FromDevice::Runtimes);
        assert!(
            matches!(device.receive(), Some(ToDevice::RuntimesList { runtimes }) if runtimes.iter().any(|r| r.runtime == "hermes"))
        );
        store.set_host("another@example.com").unwrap();
        device.send("after-transfer", FromDevice::Runtimes);
        assert!(
            matches!(device.receive(), Some(ToDevice::Error(ErrorBody { code: ErrorCode::NotAllowed, of: Some(of), .. })) if of.as_str() == "after-transfer")
        );
        let (_, first) = connect(&bridge, &phone);
        assert!(
            matches!(first, Some(ToDevice::Authenticated { capabilities, .. }) if !capabilities.iter().any(|c| c == "sandboxes" || c == "audit"))
        );
    }

    /// An engine on `layout` with a stand-in Seatbelt backend.
    fn fake_engine(layout: &crate::layout::Layout) -> crate::engine::Engine {
        use crate::{
            audit::jsonl::JsonlAuditLog, backend::fake::FakeBackend, engine::Engine,
            model::sandbox::BackendKind, state::sqlite::SqliteStateStore,
        };
        Engine::new(
            layout.clone(),
            Box::new(SqliteStateStore::new(
                layout.state_db(),
                layout.state_lock(),
                crate::state::Wait::Command,
            )),
            Box::new(JsonlAuditLog::new(layout.audit_log())),
            vec![Box::new(FakeBackend::available(BackendKind::Seatbelt))],
        )
    }

    fn provisioning_state(folder: &Path) -> crate::layout::Layout {
        use crate::{
            engine::SandboxSpec,
            model::{audit::Actor, plan::Confirm, sandbox::BackendKind},
        };
        let layout = crate::layout::Layout::at(folder.join("enclos"));
        let engine = fake_engine(&layout);
        let actor = Actor {
            user: PERSON.into(),
            host: "test".into(),
        };
        engine.init(&actor, Confirm::Yes).unwrap();
        engine
            .create_sandbox(
                &actor,
                SandboxSpec {
                    name: "lab".parse().unwrap(),
                    backend: BackendKind::Seatbelt,
                    template: "minimal".parse().unwrap(),
                },
                Confirm::Yes,
            )
            .unwrap();
        layout
    }

    /// Sandbox `lab`'s policy with `destinations` more allowed
    /// destinations, of `bytes` bytes each, through the host's own edit.
    fn allow_many(layout: &crate::layout::Layout, destinations: usize, bytes: usize) {
        use crate::model::{audit::Actor, plan::Confirm};
        let engine = fake_engine(layout);
        let before = layout.read_policy("lab").unwrap();
        let list: Vec<String> = (0..destinations)
            .map(|n| format!("\"{n:05}{}.example.com\"", "a".repeat(bytes - 17)))
            .collect();
        let after = before.replace(
            "allow_add = []",
            &format!("allow_add = [{}]", list.join(", ")),
        );
        assert_ne!(before, after);
        let actor = Actor {
            user: PERSON.into(),
            host: "test".into(),
        };
        engine
            .policy_edit(
                &actor,
                &"lab".parse().unwrap(),
                &before,
                &after,
                Confirm::Yes,
            )
            .unwrap();
    }

    /// A bridge serving `layout`'s sandboxes to the host's person, and that
    /// person's device, connected.
    fn host_device(folder: &Path, layout: &crate::layout::Layout) -> (Bridge, PhoneLink) {
        let bridge = bridge_serving(
            folder,
            SILENCE,
            Host::new(layout.clone(), "/unused/enclos".into()),
        );
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (device, first) = connect(&bridge, &phone);
        assert!(matches!(first, Some(ToDevice::Authenticated { .. })));
        (bridge, device)
    }

    /// The device's connection still answers: a `runtimes` round trip.
    fn still_answers(device: &mut PhoneLink) {
        device.send("catalog", FromDevice::Runtimes);
        assert!(matches!(
            device.receive(),
            Some(ToDevice::RuntimesList { .. })
        ));
    }

    #[test]
    fn a_policy_too_large_for_one_message_is_answered_left_unchanged_and_the_connection_goes_on() {
        use enclos_protocol::policy::{PolicyApply, PolicyChange};
        let folder = tempfile::tempdir().unwrap();
        let layout = provisioning_state(folder.path());
        allow_many(&layout, 1_500, 60);
        let (_bridge, mut device) = host_device(folder.path(), &layout);
        // An edit, reviewed on a policy the phone kept from before: refused
        // before it is applied, since the policy it makes could not be sent
        let engine = fake_engine(&layout);
        let name = "lab".parse().unwrap();
        let base = engine.mobile_policy(&name).unwrap().base;
        let change = PolicyChange {
            field: "allow".into(),
            before: None,
            after: Some("one-more.example.com".into()),
        };
        let revision = engine
            .mobile_policy_preview(&name, &base, &change)
            .unwrap()
            .revision;
        let before = layout.read_policy("lab").unwrap();
        device.send(
            "apply-1",
            FromDevice::SandboxPolicyApply {
                sandbox: "lab".into(),
                edit: PolicyApply {
                    base,
                    revision,
                    change,
                },
            },
        );
        match device.receive() {
            Some(ToDevice::Error(ErrorBody {
                of: Some(of),
                code: ErrorCode::Unsupported,
                message,
            })) => {
                assert_eq!(of.as_str(), "apply-1");
                assert!(message.contains("enclos policy edit lab"), "{message}");
            }
            other => panic!("not refused: {other:?}"),
        }
        // `unsupported`: nothing was changed
        assert_eq!(layout.read_policy("lab").unwrap(), before);
        still_answers(&mut device);
        device.send(
            "get-1",
            FromDevice::SandboxPolicyGet {
                sandbox: "lab".into(),
            },
        );
        match device.receive() {
            Some(ToDevice::Error(ErrorBody {
                of: Some(of),
                code: ErrorCode::Unsupported,
                message,
            })) => {
                assert_eq!(of.as_str(), "get-1");
                assert!(message.contains("enclos policy show lab"), "{message}");
            }
            other => panic!("not refused: {other:?}"),
        }
        still_answers(&mut device);
    }

    #[test]
    fn provisioning_install_busy_and_failures_keep_request_ids_over_the_device_connection() {
        use std::os::unix::fs::PermissionsExt;
        let folder = tempfile::tempdir().unwrap();
        let layout = provisioning_state(folder.path());
        let executable = folder.path().join("fake-enclos");
        std::fs::write(&executable, r#"#!/bin/sh
printf '%s' "${7#--requested-by=}" > "$ENCLOS_HOME/requested-by"
while [ ! -f "$ENCLOS_HOME/release" ]; do sleep 0.01; done
if [ -f "$ENCLOS_HOME/fail" ]; then
  printf '%s\n' '{"error":{"message":"installer refused the operation"}}'
  exit 1
fi
printf '%s\n' '{"sandbox":"lab","runtime":"hermes","installed":true,"login":"enclos connect lab -- hermes setup"}'
"#).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let bridge = bridge_serving(
            folder.path(),
            SILENCE,
            Host::new(layout.clone(), executable),
        );
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut device, _) = connect(&bridge, &phone);
        let install = || FromDevice::RuntimeInstall {
            sandbox: "lab".into(),
            runtime: "hermes".into(),
        };
        device.send("install-one", install());
        assert!(
            matches!(device.receive(), Some(ToDevice::OperationProgress { of, operation, sandbox, .. }) if of.as_str() == "install-one" && operation == "runtime.install" && sandbox == "lab")
        );
        device.send("install-two", install());
        assert!(
            matches!(device.receive(), Some(ToDevice::Error(ErrorBody { of: Some(of), code: ErrorCode::Busy, .. })) if of.as_str() == "install-two")
        );
        std::fs::write(layout.data().join("release"), "").unwrap();
        assert!(
            matches!(device.receive(), Some(ToDevice::RuntimeInstalled { of, sandbox, runtime, login, note: None }) if of.as_str() == "install-one" && sandbox == "lab" && runtime == "hermes" && login.contains("hermes setup"))
        );
        // The install's audit entry names the person and device that asked
        assert_eq!(
            std::fs::read_to_string(layout.data().join("requested-by")).unwrap(),
            format!("{PERSON} (device {})", phone.id)
        );
        assert!(
            matches!(device.receive(), Some(ToDevice::SandboxesList { sandboxes }) if sandboxes.iter().any(|s| s.sandbox == "lab"))
        );
        std::fs::write(layout.data().join("fail"), "").unwrap();
        device.send("install-failure", install());
        assert!(
            matches!(device.receive(), Some(ToDevice::OperationProgress { of, .. }) if of.as_str() == "install-failure")
        );
        assert!(
            matches!(device.receive(), Some(ToDevice::Error(ErrorBody { of: Some(of), code: ErrorCode::OperationFailed, message })) if of.as_str() == "install-failure" && message == "installer refused the operation")
        );
        assert!(matches!(
            device.receive(),
            Some(ToDevice::SandboxesList { .. })
        ));
        // The bridge's log keeps why, for when no phone was there to hear
        let store = Store::open(&bridge.store).unwrap();
        assert!(eventually(|| store.log_lines(20).unwrap().iter().any(
            |l| {
                l.event == "runtime.install failed"
                    && l.reason.as_deref() == Some("lab: installer refused the operation")
            }
        )));
        device.send(
            "duplicate-create",
            FromDevice::SandboxCreate {
                sandbox: "lab".into(),
                template: "minimal".into(),
            },
        );
        assert!(
            matches!(device.receive(), Some(ToDevice::OperationProgress { of, operation, .. }) if of.as_str() == "duplicate-create" && operation == "sandbox.create")
        );
        assert!(
            matches!(device.receive(), Some(ToDevice::Error(ErrorBody { of: Some(of), code: ErrorCode::OperationFailed, .. })) if of.as_str() == "duplicate-create")
        );
        assert!(matches!(
            device.receive(),
            Some(ToDevice::SandboxesList { .. })
        ));
    }

    /// The list comes at once with the version installed; the releases are
    /// looked up on a thread of their own, and a fresh list follows.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_sandboxes_request_answers_at_once_then_again_once_releases_are_looked_up() {
        use crate::state::StateStore;
        let folder = tempfile::tempdir().unwrap();
        let layout = provisioning_state(folder.path());
        let store = crate::state::sqlite::SqliteStateStore::new(
            layout.state_db(),
            layout.state_lock(),
            crate::state::Wait::Command,
        );
        let lock = store.lock().unwrap();
        let name = "lab".parse().unwrap();
        let mut record = store.get(&name).unwrap().unwrap();
        record.runtime = Some(crate::model::runtime::RuntimeKind::Hermes);
        store.put(&lock, &record).unwrap();
        drop(lock);
        let checkout = layout.sandbox_home("lab").join(".hermes/hermes-agent");
        std::fs::create_dir_all(&checkout).unwrap();
        std::fs::write(
            checkout.join("install-stamp.json"),
            r#"{"baseVersion": "0.23.1"}"#,
        )
        .unwrap();
        let bridge = bridge_serving(
            folder.path(),
            SILENCE,
            Host::new(layout.clone(), "/unused/enclos".into()),
        );
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut device, _) = connect(&bridge, &phone);
        device.send("list", FromDevice::Sandboxes);
        assert!(matches!(
            device.receive(),
            Some(ToDevice::SandboxesList { sandboxes })
                if sandboxes[0].runtime_version.as_deref() == Some("0.23.1")
                    && sandboxes[0].runtime_release.is_none()
        ));
        // Unit tests look nothing up, so the lookup fails and is kept as
        // failed; the fresh list says no release.
        assert!(matches!(
            device.receive(),
            Some(ToDevice::SandboxesList { sandboxes }) if sandboxes[0].runtime_release.is_none()
        ));
        assert!(eventually(|| layout.runtime_releases().exists()));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn provisioning_creation_reports_completion_then_fresh_inventory_over_the_device_connection() {
        let folder = tempfile::tempdir().unwrap();
        let layout = provisioning_state(folder.path());
        let bridge = bridge_serving(
            folder.path(),
            SILENCE,
            Host::new(layout.clone(), "/unused/enclos".into()),
        );
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut device, _) = connect(&bridge, &phone);
        device.send(
            "create-one",
            FromDevice::SandboxCreate {
                sandbox: "new-home".into(),
                template: "minimal".into(),
            },
        );
        assert!(
            matches!(device.receive(), Some(ToDevice::OperationProgress { of, .. }) if of.as_str() == "create-one")
        );
        assert!(
            matches!(device.receive(), Some(ToDevice::SandboxCreated { of, sandbox }) if of.as_str() == "create-one" && sandbox == "new-home")
        );
        assert!(
            matches!(device.receive(), Some(ToDevice::SandboxesList { sandboxes }) if sandboxes.iter().any(|s| s.sandbox == "new-home" && s.runtime.is_none()))
        );
        let audit = std::fs::read_to_string(layout.audit_log()).unwrap();
        assert!(
            audit.lines().any(|line| line.contains("sandbox create")
                && line.contains(&format!("{PERSON} (device {})", phone.id))),
            "{audit}"
        );
    }

    /// The first-message deadline is the first message's alone: a session
    /// that authenticated in time goes on past it. Dropping its watchdog
    /// later, or not at all, would cut every session at the deadline.
    #[test]
    fn an_authenticated_session_outlives_the_first_message_deadline() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let (mut device, first) = connect(&bridge, &phone);
        assert!(matches!(first, Some(ToDevice::Authenticated { .. })));
        std::thread::sleep(HANDSHAKE + Duration::from_secs(1));
        device.send("a-1", FromDevice::Agents);
        loop {
            match device.receive() {
                Some(ToDevice::AgentsList { .. }) => break,
                Some(_) => {}
                None => panic!("the session ended at the first-message deadline"),
            }
        }
    }

    /// A device that stops reading ends its own session once a write to it
    /// makes no progress for [`WRITE_WAIT`], said as such in the log, and
    /// the person's other device keeps getting what the agent says.
    #[test]
    fn a_device_that_stops_reading_ends_its_session_alone() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let _got = plugin(&bridge.socket);
        let stuck_phone = paired(&bridge, "n-pixel");
        let phone = paired(&bridge, "n-pixel");
        // Each syncs once connected, as the app does: a device is sent
        // messages only after its first sync
        let (mut stuck, _) = connect(&bridge, &stuck_phone);
        synced(&mut stuck, 0);
        // It never reads again, and holds little while it does not
        rustix::net::sockopt::set_socket_recv_buffer_size(stuck.socket.get_ref(), 4096).unwrap();
        let (mut device, _) = connect(&bridge, &phone);
        synced(&mut device, 0);
        start_conversation(&mut device);
        let store = Store::open(&bridge.store).unwrap();
        let stalled = || {
            store.log_lines(1000).unwrap().iter().any(|l| {
                l.event == "disconnected"
                    && l.device.as_deref() == Some(stuck_phone.id.as_str())
                    && l.reason.as_deref() == Some(STALLED)
            })
        };
        // Replies of 150,000 characters each, which both devices are sent,
        // until the one that does not read is let go; the other reads every
        // piece of each
        let reply = |device: &mut PhoneLink, n: usize| {
            say(device, &format!("long-{n}"), "long");
            let mut chars = 0;
            while chars < 150_000 {
                if let Some(ToDevice::Message(m)) = device.receive()
                    && m.from == "agent"
                {
                    chars += m.text.chars().count();
                }
            }
        };
        let started = std::time::Instant::now();
        let mut n = 0;
        while !stalled() {
            assert!(n < 100, "still connected after {n} replies");
            reply(&mut device, n);
            n += 1;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "{:?}",
            started.elapsed()
        );
        // The other device is still there, and still answered
        reply(&mut device, n);
        drop(stuck);
    }

    /// A stored message too large for a device (as an earlier bridge could
    /// store one) is passed over at sync, said in the log, and nothing else
    /// is: the message after it arrives, `synced` names the newest, and the
    /// session goes on. It once ended every sync at it.
    #[test]
    fn a_sync_passes_over_a_message_too_large_for_a_device() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let _got = plugin(&bridge.socket);
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        start_conversation(&mut device);
        let store = Store::open(&bridge.store).unwrap();
        assert!(eventually(|| store.owner("c-1").unwrap().is_some()));
        store
            .add("too-large", "c-1", &From::Agent, "a file", "reply")
            .unwrap()
            .unwrap();
        store
            .add_attachment(
                &StoredAttachment {
                    id: "f-1".into(),
                    conversation: "c-1".into(),
                    mime: format!("a/{}", "b".repeat(70_000)),
                    name: "a.bin".into(),
                    size: 1,
                },
                "too-large",
            )
            .unwrap();
        let after = store
            .add("after", "c-1", &From::Agent, "and then", "reply")
            .unwrap()
            .unwrap();
        device.send(
            "s-1",
            FromDevice::Sync {
                since: 0,
                open_items: false,
            },
        );
        let mut texts = Vec::new();
        let synced = loop {
            match device.receive() {
                Some(ToDevice::Message(m)) => texts.push(m.text),
                Some(ToDevice::Synced { seq }) => break seq,
                Some(_) => {}
                None => panic!("the bridge closed the connection"),
            }
        };
        assert_eq!(texts, ["and then"]);
        assert_eq!(synced, after);
        assert!(
            store
                .log_lines(100)
                .unwrap()
                .iter()
                .any(|l| l.event == "skipped"
                    && l.reason.as_deref().is_some_and(|r| r.contains("too-large")))
        );
        device.send("a-1", FromDevice::Agents);
        loop {
            match device.receive() {
                Some(ToDevice::AgentsList { .. }) => break,
                Some(_) => {}
                None => panic!("the session ended after the sync"),
            }
        }
    }

    /// A person who names another person's conversation as a new one of
    /// their own learns nothing of it, and it stays the other's.
    #[test]
    fn a_new_conversation_with_anothers_id_tells_nothing_of_it() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let _got = plugin(&bridge.socket);
        Store::open(&bridge.store)
            .unwrap()
            .conversation("c-1", "lab", "main", "bob@example.com")
            .unwrap();
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        start_conversation(&mut device);
        // A request answered after it: what came before is all it told
        device.send("a-1", FromDevice::Agents);
        loop {
            match device.receive_any() {
                Some(ToDevice::AgentsList { .. }) => break,
                Some(ToDevice::Conversation(c)) => {
                    assert_ne!(c.conversation.as_str(), "c-1", "told of bob's");
                }
                Some(_) => {}
                None => panic!("the bridge closed the connection"),
            }
        }
        assert_eq!(
            Store::open(&bridge.store)
                .unwrap()
                .owner("c-1")
                .unwrap()
                .as_deref(),
            Some("bob@example.com")
        );
    }

    /// The tasks a sync from 0 sends `device`, up to `synced`.
    fn synced_tasks(device: &mut PhoneLink) -> Vec<enclos_protocol::task::Task> {
        device.send(
            "sync-tasks",
            FromDevice::Sync {
                since: 0,
                open_items: false,
            },
        );
        let mut tasks = Vec::new();
        loop {
            match device.receive() {
                Some(ToDevice::Task { task }) => tasks.push(task),
                Some(ToDevice::Synced { .. }) => return tasks,
                Some(_) => {}
                None => panic!("the bridge closed the connection"),
            }
        }
    }

    /// A device of the host's person gets the kept tasks at its sync, and
    /// another person's device none: tasks can hold internal plans.
    #[test]
    fn a_sync_gives_the_hosts_person_the_kept_tasks_and_another_person_none() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let host = paired(&bridge, "n-pixel");
        let guest = paired_as(&bridge, "n-other", "guest@example.com");
        Store::open(&bridge.store)
            .unwrap()
            .put_task(
                "lab",
                &enclos_protocol::task::Task {
                    id: "t1".into(),
                    title: "Fix the login page".into(),
                    assignee: "lab/main".into(),
                    parent_id: None,
                    asked_by: None,
                    conversation: None,
                    state: enclos_protocol::task::TaskState::Running,
                    since: 1,
                    summary: None,
                    comments: None,
                },
                now(),
            )
            .unwrap();
        let (mut device, _) = connect(&bridge, &host);
        let tasks = synced_tasks(&mut device);
        assert_eq!(tasks.len(), 1);
        assert_eq!(
            (tasks[0].id.as_str(), tasks[0].assignee.as_str()),
            ("t1", "lab/main")
        );

        *bridge.whois_login.lock().unwrap() = "guest@example.com".to_owned();
        *bridge.node.lock().unwrap() = "n-other".to_owned();
        let (mut other, _) = connect_as(&bridge, &guest, "guest@example.com");
        assert!(synced_tasks(&mut other).is_empty());
    }

    fn start_conversation(device: &mut PhoneLink) {
        device.send(
            "new-1",
            FromDevice::ConversationNew {
                conversation: ConversationId::new("c-1").unwrap(),
                agent: "lab/main".to_owned(),
            },
        );
    }

    /// Syncs `device` from `since`, as the app does once authenticated: the
    /// messages it is sent, up to `synced`, whose `seq` comes last.
    fn synced(device: &mut PhoneLink, since: i64) -> (Vec<ConversationMessage>, i64) {
        device.send(
            &format!("sync-{since}"),
            FromDevice::Sync {
                since,
                open_items: false,
            },
        );
        let mut messages = Vec::new();
        loop {
            match device.receive() {
                Some(ToDevice::Message(m)) => messages.push(m),
                Some(ToDevice::Synced { seq }) => return (messages, seq),
                Some(_) => {}
                None => panic!("closed"),
            }
        }
    }

    fn say(device: &mut PhoneLink, id: &str, text: &str) {
        device.send(
            id,
            FromDevice::MessageSend {
                spoken: false,
                voice: None,
                conversation: ConversationId::new("c-1").unwrap(),
                text: text.to_owned(),
            },
        );
    }

    /// Waits up to 5 s for `done`.
    fn eventually(mut done: impl FnMut() -> bool) -> bool {
        for _ in 0..50 {
            if done() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    }

    /// What `enclos app pair` does at the terminal: waits for the request
    /// made with `code`, then answers it.
    fn terminal(
        store: &Path,
        code: &'static [u8],
        answer: &'static str,
    ) -> std::thread::JoinHandle<PairingRequest> {
        let store = store.to_owned();
        std::thread::spawn(move || {
            let store = Store::open(&store).unwrap();
            for _ in 0..100 {
                if let Some(request) = store.pairing_request(code).unwrap() {
                    store.decide_pairing(code, answer).unwrap();
                    return request;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            panic!("no pairing request");
        })
    }

    /// A new device asking to pair with `code`, named `name`: the bridge's
    /// answer, `None` when it closed the connection instead.
    fn ask_to_pair(
        bridge: &Bridge,
        code: &[u8],
        name: &str,
    ) -> (Option<PhoneLink>, Option<ToDevice>) {
        ask_to_pair_signed(bridge, code, name, Signed::Pair, PERSON)
    }

    /// [`ask_to_pair`], its signature made for `purpose`, from `login`.
    fn ask_to_pair_signed(
        bridge: &Bridge,
        code: &[u8],
        name: &str,
        purpose: Signed,
        login: &str,
    ) -> (Option<PhoneLink>, Option<ToDevice>) {
        let noise = generate_keypair().unwrap();
        let signing = SigningKey::from_slice(&[9u8; 32]).unwrap();
        let Some(mut device) = handshake(bridge, &noise.private, login) else {
            return (None, None);
        };
        let proof = enclos_protocol::pairing::proof(code, device.session.handshake_hash());
        device.send(
            "pair-1",
            FromDevice::PairRequest {
                name: name.to_owned(),
                device_key: encode(signing.verifying_key().to_sec1_point(false).as_ref()),
                proof: encode(&proof),
                sig: {
                    let signature: Signature =
                        signing.sign(&purpose.message(device.session.handshake_hash()));
                    encode(signature.to_der().as_bytes())
                },
                push: None,
            },
        );
        let answer = device.receive();
        (Some(device), answer)
    }

    #[test]
    fn a_pairing_request_signed_for_another_purpose_is_refused_and_leaves_its_code() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let store = Store::open(&bridge.store).unwrap();
        store.add_pairing(b"code-1", now() + 300).unwrap();
        // An `auth` signature of the same session does not prove a pairing
        let (_, answer) = ask_to_pair_signed(&bridge, b"code-1", "Pixel", Signed::Auth, PERSON);
        assert_eq!(
            answer,
            Some(ToDevice::PairRefused {
                reason: "bad_signature".into()
            })
        );
        assert_eq!(store.pairing_request(b"code-1").unwrap(), None);
        assert!(store.devices().unwrap().is_empty());
    }

    #[test]
    fn an_accepted_pairing_stores_the_device_its_node_and_a_plain_name() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let store = Store::open(&bridge.store).unwrap();
        store.add_pairing(b"code-1", now() + 300).unwrap();
        let terminal = terminal(&bridge.store, b"code-1", "accept");
        // A name that would redraw the terminal's question
        let (device, answer) = ask_to_pair(&bridge, b"code-1", "Pixel\r\x1b[2KAccept?\u{202e}");
        let Some(ToDevice::PairAccepted { device: id, .. }) = answer else {
            panic!("not accepted: {answer:?}");
        };
        let asked = terminal.join().unwrap();
        assert_eq!(
            (
                asked.name.as_str(),
                asked.node.as_str(),
                asked.node_id.as_str()
            ),
            ("Pixel [2KAccept?", "pixel", "n-pixel")
        );
        assert!(matches!(
            device.unwrap().receive(),
            Some(ToDevice::Authenticated { .. })
        ));
        let stored = store.device(&id).unwrap().unwrap();
        assert_eq!(stored.node.as_deref(), Some("n-pixel"));
        assert_eq!(stored.name, "Pixel [2KAccept?");
        assert!(eventually(|| store
            .paired_device(b"code-1")
            .unwrap()
            .as_deref()
            == Some(id.as_str())));
    }

    #[test]
    fn the_first_device_paired_names_the_hosts_person_whatever_the_transport_says() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let store = Store::open(&bridge.store).unwrap();
        assert_eq!(store.host_person().unwrap(), None);
        // The first paired at the terminal is the host's person, whoever
        // the transport says the host belongs to, and has Home.
        *bridge.whois_login.lock().unwrap() = "alice@example.com".to_owned();
        store.add_pairing(b"code-1", now() + 300).unwrap();
        let terminal_1 = terminal(&bridge.store, b"code-1", "accept");
        let (device, answer) = ask_to_pair_signed(
            &bridge,
            b"code-1",
            "Pixel",
            Signed::Pair,
            "alice@example.com",
        );
        assert!(
            matches!(answer, Some(ToDevice::PairAccepted { .. })),
            "{answer:?}"
        );
        terminal_1.join().unwrap();
        assert!(matches!(
            device.unwrap().receive(),
            Some(ToDevice::Authenticated { .. })
        ));
        assert_eq!(
            store.host_person().unwrap().as_deref(),
            Some("alice@example.com")
        );
        assert!(eventually(|| store
            .owner("home.lab.main")
            .unwrap()
            .as_deref()
            == Some("alice@example.com")));
        // A person paired after does not take it.
        *bridge.whois_login.lock().unwrap() = PERSON.to_owned();
        store.add_pairing(b"code-2", now() + 300).unwrap();
        let terminal_2 = terminal(&bridge.store, b"code-2", "accept");
        let (_, answer) = ask_to_pair(&bridge, b"code-2", "Phone");
        assert!(
            matches!(answer, Some(ToDevice::PairAccepted { .. })),
            "{answer:?}"
        );
        terminal_2.join().unwrap();
        assert_eq!(
            store.host_person().unwrap().as_deref(),
            Some("alice@example.com")
        );
        assert_eq!(
            store.owner("home.lab.main").unwrap().as_deref(),
            Some("alice@example.com")
        );
    }

    #[test]
    fn a_declined_pairing_stores_nothing() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let store = Store::open(&bridge.store).unwrap();
        store.add_pairing(b"code-1", now() + 300).unwrap();
        let terminal = terminal(&bridge.store, b"code-1", "decline");
        let (_, answer) = ask_to_pair(&bridge, b"code-1", "Pixel");
        terminal.join().unwrap();
        assert_eq!(
            answer,
            Some(ToDevice::PairRefused {
                reason: "declined".into()
            })
        );
        assert!(store.devices().unwrap().is_empty());
    }

    #[test]
    fn a_wrong_used_or_expired_code_is_refused() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let store = Store::open(&bridge.store).unwrap();
        store.add_pairing(b"open", now() + 300).unwrap();
        store.add_pairing(b"used", now() + 300).unwrap();
        let request = PairingRequest {
            name: "other".into(),
            person: PERSON.into(),
            node: "pixel".into(),
            node_id: "n-pixel".into(),
        };
        assert!(store.use_pairing(b"used", &request).unwrap());
        store.add_pairing(b"expired", now() - 1).unwrap();
        for code in [&b"wrong"[..], b"used", b"expired"] {
            let (_, answer) = ask_to_pair(&bridge, code, "Pixel");
            assert_eq!(
                answer,
                Some(ToDevice::PairRefused {
                    reason: "bad_proof".into()
                }),
                "{}",
                String::from_utf8_lossy(code)
            );
        }
        assert!(store.devices().unwrap().is_empty());
        // The open code is still there for its device
        assert_eq!(store.open_pairings().unwrap(), [b"open".to_vec()]);
    }

    fn refusal(bridge: &Bridge) -> String {
        let store = Store::open(&bridge.store).unwrap();
        let mut reason = None;
        assert!(eventually(|| {
            reason = store
                .log_lines(10)
                .unwrap()
                .into_iter()
                .rfind(|l| l.event == "refused")
                .and_then(|l| l.reason);
            reason.is_some()
        }));
        reason.unwrap()
    }

    #[test]
    fn a_signature_by_another_key_is_refused() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let mut phone = paired(&bridge, "n-pixel");
        phone.signing = SigningKey::from_slice(&[8u8; 32]).unwrap();
        let (_, first) = connect(&bridge, &phone);
        assert_eq!(first, None);
        assert_eq!(refusal(&bridge), "the device's signature does not hold");
    }

    #[test]
    fn a_login_the_transport_does_not_confirm_is_refused() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        // The header says victor; WhoIs says the address is mallory's
        *bridge.whois_login.lock().unwrap() = "mallory@example.com".to_owned();
        assert!(handshake(&bridge, &phone.noise_private, PERSON).is_none());
        assert!(refusal(&bridge).contains("mallory@example.com calls from"));
    }

    #[test]
    fn a_device_used_under_another_login_is_refused() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        *bridge.whois_login.lock().unwrap() = "alice@example.com".to_owned();
        let (_, first) = connect_as(&bridge, &phone, "alice@example.com");
        assert_eq!(first, None);
        assert_eq!(
            refusal(&bridge),
            format!("the device is {PERSON}'s, and alice@example.com is calling")
        );
    }

    #[test]
    fn refusals_past_the_limit_are_closed_unlogged() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        *bridge.whois_login.lock().unwrap() = "mallory@example.com".to_owned();
        let noise = generate_keypair().unwrap();
        for _ in 0..REFUSALS_PER_MINUTE + 5 {
            assert!(handshake(&bridge, &noise.private, PERSON).is_none());
        }
        let store = Store::open(&bridge.store).unwrap();
        let refused = store
            .log_lines(100)
            .unwrap()
            .iter()
            .filter(|l| l.event == "refused")
            .count();
        // Unless the minute turned while it ran
        assert!(
            (REFUSALS_PER_MINUTE as usize..=REFUSALS_PER_MINUTE as usize * 2).contains(&refused),
            "{refused}"
        );
    }

    #[test]
    fn pairing_refusals_past_the_limit_are_closed_unlogged() {
        // A loop of bad proofs must not push what the log is kept for
        // (board writes, held-task answers) out of its bounded lines.
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let store = Store::open(&bridge.store).unwrap();
        store.add_pairing(b"open", now() + 300).unwrap();
        // A code the bridge never gave out
        let wrong = crate::ids::random_bytes(16).unwrap();
        let mut answered = 0;
        for _ in 0..REFUSALS_PER_MINUTE + 5 {
            if ask_to_pair(&bridge, &wrong, "Pixel").1.is_some() {
                answered += 1;
            }
        }
        let refused = store
            .log_lines(100)
            .unwrap()
            .iter()
            .filter(|l| l.event == "refused")
            .count();
        // Unless the minute turned while it ran
        let few = REFUSALS_PER_MINUTE as usize..=REFUSALS_PER_MINUTE as usize * 2;
        assert!(few.contains(&refused), "{refused}");
        assert!(few.contains(&answered), "{answered}");
        assert_eq!(store.open_pairings().unwrap(), [b"open".to_vec()]);
    }

    /// A caller that sends its first frame a byte at a time, each within a
    /// read's wait, is still closed at the deadline: tungstenite reads a
    /// frame to its end, so the deadline was once never looked at and one
    /// caller could hold a place among the few for days.
    /// Sends `stream` a byte every half second until the bridge closes it,
    /// for at most the deadline and 5 s, and checks it closed at the
    /// deadline, not before, counted from `started`.
    fn trickle_until_closed(stream: &mut TcpStream, started: std::time::Instant) {
        use std::io::{Read, Write};
        stream
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut closed = false;
        while started.elapsed() < HANDSHAKE + Duration::from_secs(5) {
            if stream.write_all(b"a").is_err() {
                closed = true;
                break;
            }
            let mut byte = [0u8; 1];
            match stream.read(&mut byte) {
                Ok(0) => {
                    closed = true;
                    break;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                _ => {
                    closed = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        assert!(
            closed,
            "still open {:?} after connecting",
            started.elapsed()
        );
        assert!(started.elapsed() >= HANDSHAKE, "closed before the deadline");
    }

    #[test]
    fn a_caller_that_trickles_its_first_frame_is_closed_at_the_deadline() {
        use std::io::Write;
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let started = std::time::Instant::now();
        let mut socket = websocket(&bridge, PERSON);
        // A masked binary frame said to hold 60,000 bytes
        socket
            .get_mut()
            .write_all(&[0x82, 0xFE, 0xEA, 0x60, 1, 2, 3, 4])
            .unwrap();
        trickle_until_closed(socket.get_mut(), started);
        assert!(
            eventually(|| Store::open(&bridge.store)
                .unwrap()
                .log_lines(100)
                .unwrap()
                .iter()
                .any(|l| l.event == "refused" && l.reason.as_deref() == Some(TOO_SLOW))),
            "the refusal is logged as too slow"
        );
    }

    /// The pairing page's request runs under the same deadline: a caller
    /// that asks for it and then sends its request's head a byte at a time
    /// is closed at the deadline: it once held a place among the few for
    /// as long as it kept each read within 30 s.
    #[test]
    fn a_caller_that_trickles_the_pairing_pages_request_is_closed_at_the_deadline() {
        use std::io::Write;
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let started = std::time::Instant::now();
        let mut stream = TcpStream::connect(("127.0.0.1", bridge.port)).unwrap();
        stream
            .write_all(format!("GET {} HTTP/1.1\r\nX-Slow: ", super::super::page::PATH).as_bytes())
            .unwrap();
        trickle_until_closed(&mut stream, started);
    }

    #[test]
    fn callers_mid_handshake_are_few_and_a_large_frame_ends_one() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        // Callers that connect and say nothing, not even who they are
        let quiet: Vec<_> = (0..MAX_WAITING)
            .map(|_| TcpStream::connect(("127.0.0.1", bridge.port)).unwrap())
            .collect();
        assert!(eventually(
            || bridge.hub.waiting.load(Ordering::Relaxed) == MAX_WAITING
        ));
        // One more is closed at once (intentional limit handling: the accept
        // loop drops excess streams past MAX_WAITING)
        let stream = TcpStream::connect(("127.0.0.1", bridge.port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let request = format!("ws://127.0.0.1:{}/", bridge.port)
            .into_client_request()
            .unwrap();
        match tungstenite::client(request, stream) {
            Err(tungstenite::HandshakeError::Failure(tungstenite::Error::Io(ref io))) => {
                assert!(
                    !matches!(
                        io.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ),
                    "expected overflow connection to be closed by MAX_WAITING limit, not timed out: {io:?}"
                );
            }
            Err(tungstenite::HandshakeError::Failure(
                tungstenite::Error::ConnectionClosed
                | tungstenite::Error::AlreadyClosed
                | tungstenite::Error::Protocol(_),
            )) => {}
            other => {
                panic!(
                    "expected overflow connection to be closed by MAX_WAITING limit, got {other:?}"
                )
            }
        }
        assert_eq!(bridge.hub.waiting.load(Ordering::Relaxed), MAX_WAITING);
        // Once they leave, the device gets in
        drop(quiet);
        assert!(eventually(
            || bridge.hub.waiting.load(Ordering::Relaxed) == 0
        ));
        assert!(matches!(
            connect(&bridge, &phone).1,
            Some(ToDevice::Authenticated { .. })
        ));
        // A frame larger than any device-leg message ends the connection
        let mut device = handshake(&bridge, &phone.noise_private, PERSON).unwrap();
        let _ = device
            .socket
            .send(Message::Binary(vec![0; MAX_NOISE_MESSAGE + 1].into()));
        assert_eq!(device.receive(), None);
    }

    #[test]
    fn one_callers_address_holds_few_of_the_waiting_places() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        // One node's connections, upgraded and then silent
        let quiet: Vec<_> = (0..MAX_WAITING_PER_CALLER)
            .map(|_| websocket(&bridge, PERSON))
            .collect();
        std::thread::sleep(Duration::from_millis(200));
        // Its next one is refused before the handshake, and the others'
        // places are still free
        assert!(handshake(&bridge, &phone.noise_private, PERSON).is_none());
        assert!(bridge.hub.waiting.load(Ordering::Relaxed) < MAX_WAITING);
        let store = Store::open(&bridge.store).unwrap();
        assert!(eventually(|| store.log_lines(20).unwrap().iter().any(
            |l| {
                l.event == "refused"
                    && l.reason
                        .as_deref()
                        .is_some_and(|why| why.contains("too many of its connections are waiting"))
            }
        )));
        // Once they leave, the device gets in
        drop(quiet);
        assert!(eventually(|| bridge
            .hub
            .waiting_callers
            .lock()
            .unwrap()
            .is_empty()));
        assert!(matches!(
            connect(&bridge, &phone).1,
            Some(ToDevice::Authenticated { .. })
        ));
        // The bridge gives the place back on its own thread, which may be
        // after the device read its answer.
        assert!(eventually(|| bridge
            .hub
            .waiting_callers
            .lock()
            .unwrap()
            .is_empty()));
        assert!(bridge.hub.waiting_callers.lock().unwrap().is_empty());
    }

    #[test]
    fn a_bridge_whose_port_is_open_to_the_internet_takes_no_caller() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let refused = || {
            let stream = TcpStream::connect(("127.0.0.1", bridge.port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let request = format!("ws://127.0.0.1:{}/", bridge.port)
                .into_client_request()
                .unwrap();
            tungstenite::client(request, stream).is_err()
        };
        for exposure in [
            Exposure::Internet("mac.tail1234.ts.net:443".into()),
            Exposure::Unnamed("9000".into()),
        ] {
            bridge.hub.note_exposure(exposure);
            assert!(refused());
            // Settings that cannot be read leave it closed
            bridge
                .hub
                .note_exposure(Exposure::Unknown("no daemon".into()));
            assert!(refused());
            bridge.hub.note_exposure(Exposure::Network);
            assert!(matches!(
                connect(&bridge, &phone).1,
                Some(ToDevice::Authenticated { .. })
            ));
        }
        // And settings that cannot be read leave an open bridge open
        bridge
            .hub
            .note_exposure(Exposure::Unknown("no daemon".into()));
        assert!(matches!(
            connect(&bridge, &phone).1,
            Some(ToDevice::Authenticated { .. })
        ));
    }

    /// An agent given an app channel, or losing it, while the bridge runs
    /// reaches a connected device without its asking (issue #303); a device
    /// that asks while a reading is held up is answered at once.
    #[test]
    fn a_connected_device_is_sent_the_agents_as_enclos_state_changes() {
        let folder = tempfile::tempdir().unwrap();
        let changes = folder.path().join("audit.jsonl");
        std::fs::write(&changes, "").unwrap();
        let endpoint = |name: &str| AgentEndpoint {
            name: format!("lab/{name}"),
            runtime: "hermes".to_owned(),
            socket: folder.path().join(format!("{name}.sock")),
            token: TOKEN.to_owned(),
        };
        let state = Arc::new(Mutex::new(vec![endpoint("main")]));
        let read = Arc::clone(&state);
        // Held, a reading waits: a secret store that does not answer. Each
        // reading says it started.
        let gate = Arc::new(Mutex::new(()));
        let waits = Arc::clone(&gate);
        let (started, readings) = std::sync::mpsc::channel();
        let started = Mutex::new(started);
        let watch = AgentWatch::start(AgentSource::new(changes.clone(), move || {
            let _ = started.lock().unwrap().send(());
            let _open = waits.lock().unwrap();
            Ok(Served {
                agents: read.lock().unwrap().clone(),
                left_out: Vec::new(),
            })
        }))
        .unwrap();
        let bridge = bridge_built(
            folder.path(),
            SILENCE,
            Host::new(
                crate::layout::Layout::at(folder.path().join("enclos")),
                "/unused/enclos".into(),
            ),
            Vec::new(),
            Some(watch),
        );
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        let listed = |device: &mut PhoneLink| loop {
            match device.receive() {
                Some(ToDevice::AgentsList { agents }) => {
                    return agents.into_iter().map(|a| a.agent).collect::<Vec<_>>();
                }
                Some(_) => {}
                None => panic!("the bridge closed the connection"),
            }
        };
        let changed = || {
            use std::io::Write as _;
            let mut log = std::fs::OpenOptions::new()
                .append(true)
                .open(&changes)
                .unwrap();
            writeln!(log, "{{}}").unwrap();
        };
        device.send("a-1", FromDevice::Agents);
        assert_eq!(listed(&mut device), ["lab/main"]);
        // Given an app channel: sent unasked, by the background pass.
        state.lock().unwrap().push(endpoint("helper"));
        changed();
        assert_eq!(listed(&mut device), ["lab/helper", "lab/main"]);
        // Losing it: likewise.
        state.lock().unwrap().retain(|a| a.name != "lab/main");
        changed();
        assert_eq!(listed(&mut device), ["lab/helper"]);
        // A reading held up holds up no device: asked meanwhile, the
        // bridge answers with the agents served, then sends the new list.
        let held = gate.lock().unwrap();
        while readings.try_recv().is_ok() {}
        state.lock().unwrap().push(endpoint("main"));
        changed();
        // The reading has started, and waits.
        readings.recv_timeout(Duration::from_secs(10)).unwrap();
        device.send("a-2", FromDevice::Agents);
        assert_eq!(listed(&mut device), ["lab/helper"]);
        drop(held);
        assert_eq!(listed(&mut device), ["lab/helper", "lab/main"]);
    }

    #[test]
    fn a_device_that_reconnects_keeps_getting_its_messages() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let _got = plugin(&bridge.socket);
        let phone = paired(&bridge, "n-pixel");
        // The phone changed network: B opens while A is still there
        let (mut first, _) = connect(&bridge, &phone);
        start_conversation(&mut first);
        let (mut second, _) = connect(&bridge, &phone);
        synced(&mut second, 0);
        // A ends: B's route stays
        let _ = first.socket.close(None);
        let _ = first.socket.flush();
        drop(first);
        std::thread::sleep(Duration::from_millis(500));
        say(&mut second, "m-1", "still there?");
        assert!(matches!(
            second.receive(),
            Some(ToDevice::Message(ref m)) if m.text == "still there?"
        ));
    }

    #[test]
    fn a_plugin_that_never_answers_holds_no_other_device() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        // An agent that takes the connection and says nothing
        let listener = UnixListener::bind(&bridge.socket).unwrap();
        let _held = std::thread::spawn(move || {
            let held: Vec<_> = listener.incoming().take(2).collect();
            std::thread::sleep(Duration::from_secs(30));
            drop(held);
        });
        let phone = paired(&bridge, "n-pixel");
        let (mut waiting, _) = connect(&bridge, &phone);
        start_conversation(&mut waiting);
        // Its session waits for the plugin's hello, up to 10 s
        say(&mut waiting, "m-1", "hello?");
        std::thread::sleep(Duration::from_millis(300));
        // Another session is answered meanwhile
        let (mut other, _) = connect(&bridge, &phone);
        let started = std::time::Instant::now();
        other.send("a-1", FromDevice::Agents);
        loop {
            match other.receive() {
                Some(ToDevice::AgentsList { agents }) => {
                    assert_eq!(agents.len(), 1);
                    break;
                }
                Some(_) => {}
                None => panic!("closed"),
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_silent_device_is_let_go() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge_with(folder.path(), Duration::from_millis(500));
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        // Nothing from the device, not even a ping
        assert_eq!(device.receive(), None);
        let store = Store::open(&bridge.store).unwrap();
        assert!(eventually(|| store.log_lines(10).unwrap().iter().any(
            |l| l.event == "disconnected" && l.reason.as_deref() == Some(SILENT)
        )));
    }

    #[test]
    fn what_a_silent_device_was_shown_is_news_again_and_not_what_one_that_left_was() {
        for says_goodbye in [false, true] {
            let folder = tempfile::tempdir().unwrap();
            let bridge = bridge_with(folder.path(), Duration::from_millis(500));
            let phone = paired(&bridge, "n-pixel");
            let (mut device, _) = connect(&bridge, &phone);
            let store = Store::open(&bridge.store).unwrap();
            store
                .db
                .execute(
                    "INSERT INTO needs_you_alerts (person, kind, agent, item, told, due, live)
                     VALUES (?1, 'question', 'lab/main', 'q-1', 1, 0, ?2)",
                    rusqlite::params![PERSON, now()],
                )
                .unwrap();
            if says_goodbye {
                device.socket.close(None).unwrap();
                let _ = device.socket.flush();
            } else {
                while device.receive().is_some() {}
            }
            let ended = || {
                let log = store.log_lines(10).unwrap();
                log.into_iter().find(|line| line.event == "disconnected")
            };
            assert!(eventually(|| ended().is_some()));
            let reason = if says_goodbye { CLOSED } else { SILENT };
            assert_eq!(ended().unwrap().reason.as_deref(), Some(reason));
            let told = || -> i64 {
                store
                    .db
                    .query_row("SELECT told FROM needs_you_alerts", [], |row| row.get(0))
                    .unwrap()
            };
            if says_goodbye {
                std::thread::sleep(Duration::from_millis(200));
                assert_eq!(told(), 1);
            } else {
                assert!(eventually(|| told() == 0));
            }
        }
    }

    /// A stand-in plugin at `socket` that answers the bridge's hello, then
    /// does `then` with the connection; it takes up to two connections.
    fn plugin_that(
        socket: &Path,
        then: impl Fn(BufReader<UnixStream>, UnixStream) + Send + Sync + 'static,
    ) {
        plugin_with_capabilities(socket, vec![], then);
    }

    fn plugin_with_capabilities(
        socket: &Path,
        capabilities: Vec<Capability>,
        then: impl Fn(BufReader<UnixStream>, UnixStream) + Send + Sync + 'static,
    ) {
        let listener = UnixListener::bind(socket).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let stream = stream.unwrap();
                let mut out = stream.try_clone().unwrap();
                let mut lines = BufReader::new(stream);
                let mut line = Vec::new();
                lines.read_until(b'\n', &mut line).unwrap();
                let id = MessageId::new(new_id().unwrap()).unwrap();
                let hello = FromPlugin::Hello {
                    runtime: "hermes".into(),
                    agent: "main".into(),
                    capabilities: capabilities.clone(),
                };
                out.write_all(&encode_line(&Envelope::new(id, hello)))
                    .unwrap();
                then(lines, out);
            }
        });
    }

    #[test]
    fn a_message_the_bridge_could_not_store_comes_again_within_seconds() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let store = Store::open(&bridge.store).unwrap();
        store.conversation("c-1", "lab", "main", PERSON).unwrap();
        // The database refuses it, as a full disk would.
        let database = rusqlite::Connection::open(&bridge.store).unwrap();
        database
            .execute_batch(
                "CREATE TRIGGER refuse BEFORE INSERT ON messages WHEN NEW.id = 'o-1'
                 BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            )
            .unwrap();
        let (told, heard) = std::sync::mpsc::channel();
        plugin_that(&bridge.socket, move |mut lines, mut out| {
            // What its outbox holds, sent after each hello.
            let said = FromPlugin::MessageOut {
                spoken: false,
                suggested_replies: Vec::new(),
                conversation: ConversationId::new("c-1").unwrap(),
                text: "the answer".into(),
                kind: OutKind::Reply,
                reply_to: None,
                attachments: vec![],
                task_event: None,
                routine: None,
            };
            out.write_all(&encode_line(&Envelope::new(
                MessageId::new("o-1").unwrap(),
                said,
            )))
            .unwrap();
            let mut line = Vec::new();
            let mut acked = false;
            while lines.read_until(b'\n', &mut line).unwrap_or(0) > 0 {
                if let Ok(message) = decode_from_bridge(&line)
                    && let FromBridge::Ack { of } = message.body
                    && of.as_str() == "o-1"
                {
                    acked = true;
                    break;
                }
                line.clear();
            }
            let _ = told.send(acked);
        });
        // Not stored, not acknowledged, and the connection ends.
        assert_eq!(heard.recv_timeout(Duration::from_secs(10)), Ok(false));
        database.execute_batch("DROP TRIGGER refuse").unwrap();
        // The bridge opens it again, and the plugin sends it again.
        assert_eq!(heard.recv_timeout(Duration::from_secs(10)), Ok(true));
        let stored = store.since(PERSON, 0).unwrap();
        assert!(
            stored
                .iter()
                .any(|m| m.id == "o-1" && m.text == "the answer"),
            "{stored:?}"
        );
    }

    #[test]
    fn a_plugin_that_never_reads_holds_no_other_device() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        // An agent that says hello, then reads nothing more
        plugin_that(&bridge.socket, |lines, out| {
            std::thread::sleep(Duration::from_secs(30));
            drop((lines, out));
        });
        let phone = paired(&bridge, "n-pixel");
        let (mut writing, _) = connect(&bridge, &phone);
        start_conversation(&mut writing);
        // Larger than the socket's buffers: the write waits for the plugin
        say(&mut writing, "m-1", &"a".repeat(40_000));
        std::thread::sleep(Duration::from_millis(500));
        let (mut other, _) = connect(&bridge, &phone);
        let started = std::time::Instant::now();
        other.send("a-1", FromDevice::Agents);
        while !matches!(other.receive(), Some(ToDevice::AgentsList { .. })) {}
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn typing_reaches_a_device_only_for_the_agents_own_conversations() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let store = Store::open(&bridge.store).unwrap();
        // The person's conversation with another agent
        store
            .conversation("c-other", "lab", "other", PERSON)
            .unwrap();
        // On the person's message, lab/main says it types in both
        plugin_that(&bridge.socket, |mut lines, mut out| {
            let mut line = Vec::new();
            while lines.read_until(b'\n', &mut line).unwrap_or(0) > 0 {
                let message = decode_from_bridge(&line).unwrap();
                line.clear();
                if let FromBridge::MessageIn { .. } = message.body {
                    for conversation in ["c-other", "c-1"] {
                        let id = MessageId::new(new_id().unwrap()).unwrap();
                        let typing = FromPlugin::Typing {
                            conversation: ConversationId::new(conversation).unwrap(),
                            on: true,
                        };
                        out.write_all(&encode_line(&Envelope::new(id, typing)))
                            .unwrap();
                    }
                }
            }
        });
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        start_conversation(&mut device);
        say(&mut device, "m-1", "hello");
        let typing = loop {
            match device.receive() {
                Some(ToDevice::Typing { conversation, .. }) => break conversation,
                Some(_) => {}
                None => panic!("closed"),
            }
        };
        assert_eq!(typing.as_str(), "c-1");
    }

    #[test]
    fn a_device_that_pings_while_the_person_decides_stays_connected() {
        let folder = tempfile::tempdir().unwrap();
        // The person answers later than a session may stay silent
        let bridge = bridge_with(folder.path(), Duration::from_millis(1500));
        let store = Store::open(&bridge.store).unwrap();
        store.add_pairing(b"code-1", now() + 300).unwrap();
        let path = bridge.store.clone();
        let terminal = std::thread::spawn(move || {
            let store = Store::open(&path).unwrap();
            while store.pairing_request(b"code-1").unwrap().is_none() {
                std::thread::sleep(Duration::from_millis(50));
            }
            std::thread::sleep(Duration::from_secs(3));
            store.decide_pairing(b"code-1", "accept").unwrap();
        });
        let noise = generate_keypair().unwrap();
        let signing = SigningKey::from_slice(&[9u8; 32]).unwrap();
        let mut device = handshake(&bridge, &noise.private, PERSON).unwrap();
        let proof = enclos_protocol::pairing::proof(b"code-1", device.session.handshake_hash());
        device.send(
            "pair-1",
            FromDevice::PairRequest {
                name: "Pixel".to_owned(),
                device_key: encode(signing.verifying_key().to_sec1_point(false).as_ref()),
                proof: encode(&proof),
                sig: {
                    let signature: Signature =
                        signing.sign(&Signed::Pair.message(device.session.handshake_hash()));
                    encode(signature.to_der().as_bytes())
                },
                push: None,
            },
        );
        // Pings, as the app does, until the answer comes
        let stream = device.socket.get_ref().try_clone().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let answer = loop {
            device
                .socket
                .send(Message::Ping(Vec::new().into()))
                .unwrap();
            match device.socket.read() {
                Ok(Message::Binary(bytes)) => {
                    let plain = device.session.decrypt(&bytes).unwrap();
                    break decode_to_device(&plain).unwrap().body;
                }
                Ok(Message::Close(_)) => panic!("closed"),
                Ok(_) => {}
                Err(tungstenite::Error::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => panic!("{e}"),
            }
        };
        terminal.join().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert!(
            matches!(answer, ToDevice::PairAccepted { .. }),
            "{answer:?}"
        );
        assert!(matches!(
            device.receive(),
            Some(ToDevice::Authenticated { .. })
        ));
        // Its session goes on
        device.send("a-1", FromDevice::Agents);
        loop {
            match device.receive() {
                Some(ToDevice::AgentsList { .. }) => break,
                Some(_) => {}
                None => panic!("the new device's session ended"),
            }
        }
    }

    #[test]
    fn a_message_sent_twice_reaches_the_agent_once() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let got = plugin(&bridge.socket);
        let phone = paired(&bridge, "n-pixel");
        let (mut device, first) = connect(&bridge, &phone);
        assert!(matches!(first, Some(ToDevice::Authenticated { .. })));
        start_conversation(&mut device);
        synced(&mut device, 0);
        // The device did not hear back, and sends the same message again
        say(&mut device, "m-1", "hi");
        say(&mut device, "m-1", "hi");
        say(&mut device, "m-2", "and then");
        assert!(eventually(|| got.lock().unwrap().len() >= 2));
        std::thread::sleep(Duration::from_millis(300));
        let got = got.lock().unwrap().clone();
        assert_eq!(
            got.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(),
            ["hi", "and then"]
        );
        // The echoes: one per message
        let echoes: Vec<_> = (0..2).map(|_| device.receive().unwrap()).collect();
        assert!(
            matches!(&echoes[..], [ToDevice::Message(a), ToDevice::Message(b)] if a.text == "hi" && b.text == "and then"),
            "{echoes:?}"
        );
        let store = Store::open(&bridge.store).unwrap();
        assert_eq!(store.since(PERSON, 0).unwrap().len(), 2);
        assert!(eventually(|| store
            .pending("lab", "main")
            .unwrap()
            .is_empty()));
    }

    #[test]
    fn a_long_answer_reaches_the_device_in_messages_that_fit() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let _got = plugin(&bridge.socket);
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        start_conversation(&mut device);
        synced(&mut device, 0);
        say(&mut device, "m-1", "long");
        let mut text = String::new();
        let mut seqs = Vec::new();
        while text.chars().count() < 150_000 {
            match device.receive().unwrap() {
                ToDevice::Message(m) if m.from == "agent" => {
                    seqs.push(m.seq);
                    text.push_str(&m.text);
                }
                _ => {}
            }
        }
        assert_eq!(text, "é".repeat(150_000));
        assert!(seqs.len() > 1);
        assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");
        // As stored: a sync gives the same pieces
        let stored = Store::open(&bridge.store)
            .unwrap()
            .since(PERSON, 0)
            .unwrap();
        assert_eq!(stored.len(), 1 + seqs.len());
    }

    #[test]
    fn a_message_waits_for_its_agent() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        start_conversation(&mut device);
        synced(&mut device, 0);
        // No plugin listens: the sandbox is stopped
        say(&mut device, "m-1", "are you there?");
        let echo = device.receive().unwrap();
        assert!(matches!(echo, ToDevice::Message(ref m) if m.text == "are you there?"));
        let Some(ToDevice::Error(error)) = device.receive() else {
            panic!("no error");
        };
        assert_eq!(error.code, ErrorCode::AgentUnavailable);
        assert_eq!(error.of.unwrap().as_str(), "m-1");
        // The agent is back: it gets the message, once
        let got = plugin(&bridge.socket);
        assert!(eventually(|| !got.lock().unwrap().is_empty()));
        let store = Store::open(&bridge.store).unwrap();
        assert!(eventually(|| store
            .pending("lab", "main")
            .unwrap()
            .is_empty()));
        std::thread::sleep(Duration::from_millis(300));
        let got = got.lock().unwrap().clone();
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].1, "are you there?");
    }

    #[test]
    fn a_device_gets_no_message_before_its_sync_and_then_none_out_of_order() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let _got = plugin(&bridge.socket);
        let store = Store::open(&bridge.store).unwrap();
        store.conversation("c-1", "lab", "main", PERSON).unwrap();
        // Said while the device was away
        store
            .add("a-1", "c-1", &From::Agent, "while you were away", "reply")
            .unwrap();
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        // A message stored before the device synced comes with its sync,
        // after the ones before it, never before them: a device that kept
        // it and lost the connection would sync from past them.
        say(&mut device, "m-1", "back");
        let (messages, last) = synced(&mut device, 0);
        let texts: Vec<_> = messages.iter().map(|m| m.text.as_str()).collect();
        assert_eq!(texts, ["while you were away", "back"]);
        assert_eq!(last, messages[1].seq);
        // Stored by one thread, passed on by another after a later one:
        // the later one comes after it, not alone.
        store
            .add("a-2", "c-1", &From::Agent, "stored first", "reply")
            .unwrap();
        say(&mut device, "m-2", "and now");
        let mut next = Vec::new();
        while next.len() < 2 {
            if let Some(ToDevice::Message(m)) = device.receive() {
                next.push(m);
            }
        }
        assert_eq!(next[0].text, "stored first");
        assert_eq!(next[1].text, "and now");
        assert!(last < next[0].seq && next[0].seq < next[1].seq);
    }

    #[test]
    fn a_sync_from_past_every_stored_message_still_gets_the_next_one() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let _got = plugin(&bridge.socket);
        let store = Store::open(&bridge.store).unwrap();
        store.conversation("c-1", "lab", "main", PERSON).unwrap();
        store
            .add("a-1", "c-1", &From::Agent, "before", "reply")
            .unwrap();
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        // The device holds a `seq` this database never reached, as after
        // `app.db` was restored from an older copy
        let (messages, _) = synced(&mut device, 500);
        assert!(messages.is_empty());
        // The next message is not taken as one the connection sent
        say(&mut device, "m-1", "after");
        loop {
            match device.receive() {
                Some(ToDevice::Message(m)) => {
                    assert_eq!(m.text, "after");
                    break;
                }
                Some(_) => {}
                None => panic!("closed"),
            }
        }
    }

    #[test]
    fn an_unpaired_device_is_cut_off_at_once() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let got = plugin(&bridge.socket);
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        start_conversation(&mut device);
        let store = Store::open(&bridge.store).unwrap();
        assert!(store.remove_device(&phone.id).unwrap());
        // The connection ends without another word from the device
        assert_eq!(device.receive(), None);
        // What it sends after is not the agent's
        let _ = device.socket.send(Message::Binary(vec![0; 32].into()));
        std::thread::sleep(Duration::from_millis(300));
        assert!(got.lock().unwrap().is_empty());
        let log = store.log_lines(10).unwrap();
        assert!(
            log.iter()
                .any(|l| l.event == "disconnected" && l.reason.as_deref() == Some(UNPAIRED)),
            "{log:?}"
        );
        // And it cannot come back
        let (_, first) = connect(&bridge, &phone);
        assert_eq!(first, None);
    }

    #[test]
    fn an_unpaired_device_blocked_in_receive_cannot_mutate_state() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let got = plugin(&bridge.socket);
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        start_conversation(&mut device);
        // The conversation exists once the sync sent after it is answered.
        synced(&mut device, 0);
        // Unpair the device while its session is blocked in `receive`: the
        // hook runs after the message arrived and before it is dispatched,
        // so the pairing check between them sees the unpairing.
        let hook_store = Store::open(&bridge.store).unwrap();
        let id = phone.id.clone();
        *bridge.hub.received.lock().unwrap() = Some(Box::new(move |body| {
            if matches!(body, FromDevice::MessageSend { .. }) {
                hook_store.remove_device(&id).unwrap();
            }
        }));
        say(&mut device, "m-1", "while unpaired");
        // Cut off before the message is dispatched: it gets no answer, and
        // the message is neither stored nor sent to the agent.
        assert_eq!(device.receive(), None);
        assert!(
            got.lock().unwrap().is_empty(),
            "an unpaired device's message reached the agent"
        );
        let store = Store::open(&bridge.store).unwrap();
        assert!(
            store.since(PERSON, 0).unwrap().is_empty(),
            "an unpaired device's message was stored"
        );
        let log = store.log_lines(10).unwrap();
        assert!(
            log.iter()
                .any(|l| l.event == "disconnected" && l.reason.as_deref() == Some(UNPAIRED)),
            "{log:?}"
        );
    }

    /// A read-only request is cut off the same way: unpaired while its
    /// session was blocked in `receive`, the device gets no answer to a
    /// read either — no list, not even a refusal.
    #[test]
    fn an_unpaired_device_blocked_in_receive_gets_no_answer_to_a_read() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        start_conversation(&mut device);
        synced(&mut device, 0);
        let hook_store = Store::open(&bridge.store).unwrap();
        let id = phone.id.clone();
        *bridge.hub.received.lock().unwrap() = Some(Box::new(move |body| {
            if matches!(body, FromDevice::Agents) {
                hook_store.remove_device(&id).unwrap();
            }
        }));
        device.send("a-1", FromDevice::Agents);
        assert_eq!(device.receive(), None);
    }

    /// A device whose keys changed while its session was blocked in
    /// `receive` cannot forget itself: the request is cut off before
    /// `forget` removes the row or writes its `app forget` audit entry.
    #[test]
    fn a_rekeyed_device_blocked_in_receive_cannot_forget() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        start_conversation(&mut device);
        synced(&mut device, 0);
        let hook_store = Store::open(&bridge.store).unwrap();
        let id = phone.id.clone();
        *bridge.hub.received.lock().unwrap() = Some(Box::new(move |body| {
            if matches!(body, FromDevice::DeviceForget) {
                hook_store
                    .db
                    .execute(
                        "UPDATE devices SET device_key = ?1 WHERE id = ?2",
                        rusqlite::params![vec![9u8; 65], id],
                    )
                    .unwrap();
            }
        }));
        device.send("f-1", FromDevice::DeviceForget);
        // Cut off before `forget` runs: no answer, the row stays, and no
        // `app forget` entry reaches the audit log.
        assert_eq!(device.receive(), None);
        let store = Store::open(&bridge.store).unwrap();
        assert!(
            store.device(&phone.id).unwrap().is_some(),
            "a rekeyed device's forget removed its row"
        );
        let audit = std::fs::read_to_string(audit_log(folder.path())).unwrap();
        assert!(!audit.contains("app forget"), "{audit}");
    }

    /// Where the bridge in `folder` writes its audit log, made ready.
    fn audit_log(folder: &Path) -> PathBuf {
        let log = crate::layout::Layout::at(folder.join("enclos")).audit_log();
        std::fs::create_dir_all(log.parent().unwrap()).unwrap();
        std::fs::write(&log, "").unwrap();
        log
    }

    #[test]
    fn a_forgotten_device_is_audited_or_stays_paired() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        // No audit log: refused, and the device stays paired
        device.send("forget-1", FromDevice::DeviceForget);
        let Some(ToDevice::Error(error)) = device.receive() else {
            panic!("not refused");
        };
        assert_eq!(error.code, ErrorCode::Internal);
        assert_eq!(error.of.unwrap().as_str(), "forget-1");
        let store = Store::open(&bridge.store).unwrap();
        assert!(store.device(&phone.id).unwrap().is_some());
        // With one, forgotten, and the audit log says who and which
        let log = audit_log(folder.path());
        device.send("forget-2", FromDevice::DeviceForget);
        assert!(matches!(device.receive(), Some(ToDevice::Ack { .. })));
        assert!(store.device(&phone.id).unwrap().is_none());
        let audit = std::fs::read_to_string(log).unwrap();
        assert!(audit.contains("app forget"), "{audit}");
        assert!(audit.contains(&phone.id), "{audit}");
        assert!(audit.contains(PERSON), "{audit}");
        // And the device's name, which the actor no longer carries
        assert!(audit.contains("Pixel"), "{audit}");
    }

    #[test]
    fn a_device_forgotten_on_one_connection_loses_its_others() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        audit_log(folder.path());
        let phone = paired(&bridge, "n-pixel");
        // A connection left half open, and the one the device reconnected on
        let (mut old, _) = connect(&bridge, &phone);
        let (mut new, _) = connect(&bridge, &phone);
        new.send("forget-1", FromDevice::DeviceForget);
        assert!(matches!(new.receive(), Some(ToDevice::Ack { .. })));
        assert_eq!(new.receive(), None);
        // The other one ends too, with nothing more from the bridge
        assert_eq!(old.receive(), None);
        let (_, first) = connect(&bridge, &phone);
        assert_eq!(first, None);
    }

    #[test]
    fn a_device_from_another_node_is_refused() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        // Its keys, used from another node of the same person
        *bridge.node.lock().unwrap() = "n-laptop".to_owned();
        let (_, first) = connect(&bridge, &phone);
        assert_eq!(first, None);
        let log = Store::open(&bridge.store).unwrap().log_lines(10).unwrap();
        let refused = log.iter().find(|l| l.event == "refused").unwrap();
        assert!(
            refused.reason.as_deref().unwrap().contains("another node"),
            "{refused:?}"
        );
        // From its own node, it gets in
        *bridge.node.lock().unwrap() = "n-pixel".to_owned();
        let (_, first) = connect(&bridge, &phone);
        assert!(matches!(first, Some(ToDevice::Authenticated { .. })));
    }

    fn step(conversation: &str, call: &str, name: &str, label: Option<&str>) -> ToolStep {
        ToolStep {
            conversation: ConversationId::new(conversation).unwrap(),
            call: call.to_owned(),
            name: name.to_owned(),
            label: label.map(str::to_owned),
            phase: ToolPhase::Start,
            ok: None,
            duration_ms: None,
        }
    }

    #[test]
    fn a_tool_step_goes_only_to_the_owner_of_the_agents_own_conversation() {
        let folder = tempfile::tempdir().unwrap();
        let store = Store::open(&folder.path().join("app.db")).unwrap();
        store
            .conversation("c-a", "lab", "a", "alice@example.com")
            .unwrap();
        store
            .conversation("c-b", "lab", "b", "bob@example.com")
            .unwrap();
        let (owner, _) = tool_step(&store, "lab/a", step("c-a", "1", "terminal", None)).unwrap();
        assert_eq!(owner, "alice@example.com");
        // Agent lab/a cannot show a step in a conversation of lab/b, nor in
        // one the bridge does not know.
        assert_eq!(
            tool_step(&store, "lab/a", step("c-b", "1", "terminal", None)),
            None
        );
        assert_eq!(
            tool_step(&store, "lab/a", step("c-x", "1", "terminal", None)),
            None
        );
    }

    #[test]
    fn a_tool_step_is_cut_to_fit_and_shows_its_hidden_characters() {
        let folder = tempfile::tempdir().unwrap();
        let store = Store::open(&folder.path().join("app.db")).unwrap();
        store
            .conversation("c-a", "lab", "a", "alice@example.com")
            .unwrap();
        // Each field far above one Noise message.
        let huge = "x".repeat(70_000);
        let (_, cut) = tool_step(&store, "lab/a", step("c-a", &huge, &huge, Some(&huge))).unwrap();
        assert_eq!(cut.call.chars().count(), MAX_TOOL_CALL_CHARS);
        assert_eq!(cut.name.chars().count(), MAX_TOOL_NAME_CHARS);
        assert_eq!(
            cut.label.as_deref().map(|l| l.chars().count()),
            Some(MAX_TOOL_LABEL_CHARS)
        );
        let sealed = encode_line(&Envelope::new(
            MessageId::new("m-1").unwrap(),
            ToDevice::Tool(cut),
        ));
        assert!(sealed.len() < 2_000);
        // What the person reads is what runs: a reversed tail is written out,
        // and a label stays on one line.
        let (_, shown) = tool_step(
            &store,
            "lab/a",
            step(
                "c-a",
                "1",
                "term\u{200B}inal",
                Some("rm -rf ~/\u{202E}txt.\nls"),
            ),
        )
        .unwrap();
        assert_eq!(shown.name, "term⟨U+200B⟩inal");
        assert_eq!(shown.label.as_deref(), Some("rm -rf ~/⟨U+202E⟩txt. ls"));
    }

    fn call_usage_now(
        store: &Store,
        agent: &str,
        call: CallUsage,
    ) -> rusqlite::Result<Option<(String, UsageUpdate)>> {
        call_usage(store, agent, call, 1_800_000_000)
    }

    fn call(conversation: &str, model: Option<&str>, calls: u32, input: u64) -> CallUsage {
        CallUsage {
            conversation: ConversationId::new(conversation).unwrap(),
            model: model.map(str::to_owned),
            model_provider: None,
            background: false,
            calls,
            tokens: enclos_protocol::usage::UsageTokens {
                input: Some(input),
                cache_read: Some(1_000),
                ..Default::default()
            },
        }
    }

    #[test]
    fn usage_adds_up_in_the_agents_own_conversation_and_goes_to_its_owner() {
        let folder = tempfile::tempdir().unwrap();
        let store = Store::open(&folder.path().join("app.db")).unwrap();
        store
            .conversation("c-a", "lab", "a", "alice@example.com")
            .unwrap();
        store
            .conversation("c-b", "lab", "b", "bob@example.com")
            .unwrap();
        let (owner, first) = call_usage_now(&store, "lab/a", call("c-a", Some("gpt"), 1, 10))
            .unwrap()
            .unwrap();
        assert_eq!(owner, "alice@example.com");
        assert_eq!(first.total.calls, 1);
        let (_, second) = call_usage_now(&store, "lab/a", call("c-a", None, 2, 5))
            .unwrap()
            .unwrap();
        assert_eq!(second.total.calls, 3);
        assert_eq!(second.total.tokens.input, Some(15));
        assert_eq!(second.total.tokens.cache_read, Some(2_000));
        // Never reported: still not counted, not 0.
        assert_eq!(second.total.tokens.output, None);
        assert_eq!(store.usage("c-a").unwrap(), Some(second.total));
        // Agent lab/a adds nothing to lab/b's conversation, nor to one the
        // bridge does not know.
        assert_eq!(
            call_usage_now(&store, "lab/a", call("c-b", None, 1, 1)).unwrap(),
            None
        );
        assert_eq!(
            call_usage_now(&store, "lab/a", call("c-x", None, 1, 1)).unwrap(),
            None
        );
        assert_eq!(store.usage("c-b").unwrap(), None);
        // The total reaches a device with the conversation.
        let c = store.conversation_info("c-a").unwrap().unwrap();
        let info = conversation_info(&store, c).unwrap();
        assert_eq!(info.usage, Some(second.total));
    }

    #[test]
    fn a_device_asks_for_its_persons_usage_over_a_window_and_gets_it_by_agent_from_the_hour() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.conversation("c-mine", "lab", "main", PERSON).unwrap();
        store
            .conversation("c-other", "lab", "main", "other@example.com")
            .unwrap();
        let now = crate::bridge::store::now();
        for c in ["c-mine", "c-other"] {
            call_usage(&store, "lab/main", call(c, None, 1, 10), now)
                .unwrap()
                .unwrap();
        }
        let (mut device, _) = connect(&bridge, &phone);
        let since = u64::try_from(now - 3600 + 123).unwrap();
        device.send(
            "u1",
            FromDevice::UsageGet {
                since,
                bucket: None,
                offset: None,
                sandbox: None,
                agent: None,
                cost: false,
            },
        );
        let Some(ToDevice::UsageReport {
            of,
            since: from,
            agents,
            ..
        }) = device.receive()
        else {
            panic!("a usage report")
        };
        assert_eq!(of.as_str(), "u1");
        assert_eq!(from, since / 3600 * 3600);
        // The person's own conversations alone.
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].agent, "lab/main");
        assert_eq!(agents[0].total.tokens.input, Some(10));
        // A window starting after any time: nothing, and no failure.
        device.send(
            "u2",
            FromDevice::UsageGet {
                since: u64::MAX,
                bucket: None,
                offset: None,
                sandbox: None,
                agent: None,
                cost: false,
            },
        );
        assert!(
            matches!(device.receive(), Some(ToDevice::UsageReport { of, agents, .. }) if of.as_str() == "u2" && agents.is_empty())
        );
        // More agents than one report lists: the first, by name.
        let many = enclos_protocol::usage::MAX_REPORT_AGENTS + 1;
        for i in 0..many {
            let agent = format!("a{i:03}");
            store
                .conversation(&format!("c-{agent}"), "lab", &agent, PERSON)
                .unwrap();
            call_usage(
                &store,
                &format!("lab/{agent}"),
                call(&format!("c-{agent}"), None, 1, 1),
                now,
            )
            .unwrap()
            .unwrap();
        }
        device.send(
            "u3",
            FromDevice::UsageGet {
                since: 0,
                bucket: None,
                offset: None,
                sandbox: None,
                agent: None,
                cost: false,
            },
        );
        let Some(ToDevice::UsageReport { agents, .. }) = device.receive() else {
            panic!("a usage report")
        };
        assert_eq!(agents.len(), enclos_protocol::usage::MAX_REPORT_AGENTS);
        assert_eq!(agents[0].agent, "lab/a000");
        assert!(agents.windows(2).all(|w| w[0].agent < w[1].agent));
    }

    #[test]
    fn usage_at_the_report_byte_limit_reaches_the_bridge() {
        use crate::engine::{Fact, PricesRead, SandboxUsage, UsageView};

        const LIMIT: usize = 1 << 20;
        const HOURS: u64 = 240;
        const AGENTS: u64 = 12;
        let folder = tempfile::tempdir().unwrap();
        let home = folder.path();
        let latest = u64::try_from(crate::bridge::store::now()).unwrap() / 3600 * 3600 - 7200;
        let first = latest - (HOURS - 1) * 3600;
        let names: Vec<_> = (1..=AGENTS).map(|i| format!("agent-{i:02}")).collect();
        let long_model = "🦉\"\\".repeat(60);
        let long_provider = "🦉".repeat(200);
        for (index, name) in (1..=AGENTS).zip(&names) {
            let profile = home.join(".hermes/profiles").join(name);
            std::fs::create_dir_all(&profile).unwrap();
            let db = rusqlite::Connection::open(profile.join("state.db")).unwrap();
            db.execute_batch(
                "CREATE TABLE sessions(id TEXT, started_at INTEGER, model TEXT,
                    billing_provider TEXT, api_call_count INTEGER, input_tokens INTEGER);",
            )
            .unwrap();
            db.execute(
                "WITH RECURSIVE hours(n) AS (
                    VALUES (0) UNION ALL SELECT n + 1 FROM hours WHERE n + 1 < ?1
                 )
                 INSERT INTO sessions
                 SELECT 's' || n, ?2 + n * 3600, ?3, ?4, ?5, (n + 1) * ?5
                 FROM hours",
                rusqlite::params![
                    HOURS as i64,
                    first as i64,
                    long_model,
                    long_provider,
                    index as i64
                ],
            )
            .unwrap();
            // A priced model in each of the final two hours. The last hour
            // has two models, even though the cross-hour folds start much earlier.
            db.execute(
                "UPDATE sessions SET model = 'claude-opus-5-5', billing_provider = 'anthropic'
                 WHERE started_at = ?1",
                [latest as i64 - 3600],
            )
            .unwrap();
            db.execute(
                "INSERT INTO sessions VALUES ('extra', ?1, 'claude-opus-5-5', 'anthropic', 2, 100)",
                [latest as i64],
            )
            .unwrap();
        }

        let report = home.join("report.json");
        let child = std::process::Command::new("python3")
            .args(["-I", "-c", include_str!("../runtime/hermes/usage.py")])
            .arg(&report)
            .arg(first.to_string())
            .args(&names)
            .env("HOME", home)
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
        let mut data = std::fs::read(&report).unwrap();
        assert!(data.len() <= LIMIT, "producer wrote {} bytes", data.len());
        eprintln!("usage producer wrote {} bytes (limit {LIMIT})", data.len());
        let asked: Vec<_> = names.iter().map(String::as_str).collect();

        // JSON whitespace preserves the producer's records and gives two
        // valid documents exactly one byte apart across the reader's cap.
        data.resize(LIMIT, b' ');
        std::fs::write(&report, &data).unwrap();
        let agents = crate::engine::read_usage_fixture(&report, home, &asked).unwrap();
        data.push(b' ');
        std::fs::write(&report, &data).unwrap();
        assert_eq!(
            crate::engine::read_usage_fixture(&report, home, &asked).unwrap_err(),
            format!("is larger than {LIMIT} bytes")
        );
        assert_eq!(agents.len() as u64, AGENTS);
        let totals = |index| (HOURS * index + 2, HOURS * (HOURS + 1) / 2 * index + 100);
        for (index, (agent, name)) in (1..=AGENTS).zip(agents.iter().zip(&names)) {
            assert_eq!(&agent.agent, name);
            let Fact::Known(records) = &agent.usage else {
                panic!("missing records for {name}");
            };
            let hours = records.hours.as_ref().unwrap();
            let oldest = hours.first().unwrap();
            let last = hours.last().unwrap();
            assert_eq!(oldest.folded_from, Some(first as i64));
            let span = (oldest.at as u64 - first) / 3600 + 1;
            assert!(span > 1 && span < HOURS - 2);
            assert_eq!(oldest.calls, Some(span * index));
            assert_eq!(oldest.tokens.input, Some(span * (span + 1) / 2 * index));
            assert!(oldest.model.is_none() && oldest.model_provider.is_none());
            assert_eq!(hours.len() as u64, HOURS - span + 1);
            assert!(hours.windows(2).all(|w| w[1].at - w[0].at == 3600));
            for h in &hours[1..hours.len() - 1] {
                assert!(h.folded_from.is_none() && h.model.is_some() && h.model_provider.is_some());
                assert_eq!(h.calls, Some(index));
                assert_eq!(
                    h.tokens.input,
                    Some(((h.at as u64 - first) / 3600 + 1) * index)
                );
            }
            assert_eq!(last.at, latest as i64);
            assert_eq!(last.folded_from, Some(last.at));
            assert!(last.model.is_none() && last.model_provider.is_none());
            assert_eq!(last.calls, Some(index + 2));
            assert_eq!(last.tokens.input, Some(HOURS * index + 100));
            let (calls, input) = totals(index);
            assert_eq!(hours.iter().map(|h| h.calls.unwrap()).sum::<u64>(), calls);
            assert_eq!(
                hours.iter().map(|h| h.tokens.input.unwrap()).sum::<u64>(),
                input
            );
            assert_eq!(
                records.models.iter().map(|m| m.calls.unwrap()).sum::<u64>(),
                calls
            );
            assert_eq!(
                records
                    .models
                    .iter()
                    .map(|m| m.tokens.input.unwrap())
                    .sum::<u64>(),
                input
            );
            assert_eq!(records.models.len(), 2);
            let priced = records
                .models
                .iter()
                .find(|m| {
                    m.model.as_deref() == Some("claude-opus-5-5")
                        && m.model_provider.as_deref() == Some("anthropic")
                })
                .unwrap();
            assert_eq!(priced.calls, Some(index + 2));
            assert_eq!(priced.tokens.input, Some((HOURS - 1) * index + 100));
        }

        let bridge = bridge(home);
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let guest = "another@example.com";
        for (conversation, owner, input) in [("c-host", PERSON, 99), ("c-guest", guest, 21)] {
            store
                .conversation(conversation, "lab", &names[0], owner)
                .unwrap();
            call_usage(
                &store,
                "lab/agent-01",
                call(conversation, None, 1, input),
                latest as i64,
            )
            .unwrap()
            .unwrap();
        }
        bridge.hub.runtime_usage.seed(&UsageView {
            since: crate::model::Timestamp::from_second(first as i64).unwrap(),
            sandboxes: vec![SandboxUsage {
                name: "lab".parse().unwrap(),
                runtime: None,
                agents: Fact::Known(agents),
                total: Default::default(),
            }],
            total: Default::default(),
            prices: PricesRead {
                override_file: "prices.toml".into(),
                override_read: crate::pricing::OverrideRead::Absent,
            },
        });
        let request = |device: &mut PhoneLink, id, since, bucket, agent: Option<String>| {
            device.send(
                id,
                FromDevice::UsageGet {
                    since,
                    bucket,
                    offset: None,
                    sandbox: Some("lab".into()),
                    agent,
                    cost: true,
                },
            );
            device.receive()
        };
        let (mut device, _) = connect(&bridge, &phone);
        let Some(ToDevice::UsageReport { of, agents, .. }) =
            request(&mut device, "whole", first, None, None)
        else {
            panic!("expected the whole report");
        };
        assert_eq!(of.as_str(), "whole");
        assert_eq!(agents.len() as u64, AGENTS);
        for (index, (agent, name)) in (1..=AGENTS).zip(agents.iter().zip(&names)) {
            assert_eq!(agent.agent, format!("lab/{name}"));
            assert!(agent.outside);
            let (calls, input) = totals(index);
            assert_eq!(agent.total.calls, calls);
            assert_eq!(agent.total.tokens.input, Some(input));
        }
        let cut = first + 3600;
        assert!(matches!(request(&mut device, "cut", cut, None, None),
            Some(ToDevice::Error(e)) if e.code == ErrorCode::OperationFailed
                && e.of.as_ref().is_some_and(|of| of.as_str() == "cut")
                && e.message.contains("window starts")));
        let Some(ToDevice::UsageReport { series, sum, .. }) = request(
            &mut device,
            "recent",
            latest - 3600,
            Some(3600),
            Some(names[0].clone()),
        ) else {
            panic!("expected the recent hours' series");
        };
        assert_eq!(series.len(), 1);
        assert_eq!(series[0].points.len(), 2);
        let [priced, combined] = sum.as_slice() else {
            panic!("expected two hourly points");
        };
        assert_eq!(priced.at, latest - 3600);
        assert!(priced.cost.unwrap().usd_micros > 0);
        assert_eq!(combined.at, latest);
        assert_eq!((combined.calls, combined.tokens), (3, Some(HOURS + 100)));
        let cost = combined.cost.unwrap();
        assert_eq!(cost.usd_micros, 0);
        assert_eq!(cost.unpriced, HOURS + 100);

        *bridge.whois_login.lock().unwrap() = guest.into();
        *bridge.node.lock().unwrap() = "n-guest".into();
        let guest_phone = paired_as(&bridge, "n-guest", guest);
        let (mut device, _) = connect_as(&bridge, &guest_phone, guest);
        let Some(ToDevice::UsageReport {
            agents, outside, ..
        }) = request(&mut device, "guest", cut, None, None)
        else {
            panic!("expected the guest's own window across the fold");
        };
        assert!(!outside);
        let [agent] = agents.as_slice() else {
            panic!("expected only the guest's agent");
        };
        assert_eq!(agent.agent, "lab/agent-01");
        assert_eq!(agent.total.calls, 1);
        assert_eq!(agent.total.tokens.input, Some(21));
    }

    #[test]
    fn usage_windows_refuse_to_split_folded_runtime_hours() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let at = crate::bridge::store::now().div_euclid(3600) * 3600 - 3600;
        let from = at - 7200;
        store.conversation("c-app", "lab", "main", PERSON).unwrap();
        call_usage(&store, "lab/main", call("c-app", None, 1, 99), at)
            .unwrap()
            .unwrap();
        let fixture = format!(
            r#"{{"format":1,"agents":[{{"agent":"main","found":true,"hours":[
                {{"at":{at},"folded":true,"folded_from":{from},"calls":7,"tokens":{{"input":42}}}}
            ]}},{{"agent":"scout","error":"folded hour count exceeds unsigned 64-bit range"}}]}}"#
        );
        let agents = crate::engine::parse_usage_fixture(&fixture, &["main", "scout"]);
        store
            .conversation("c-scout", "lab", "scout", PERSON)
            .unwrap();
        call_usage(&store, "lab/scout", call("c-scout", None, 1, 13), at)
            .unwrap()
            .unwrap();
        bridge.hub.runtime_usage.seed(&crate::engine::UsageView {
            since: crate::model::Timestamp::from_second(from).unwrap(),
            sandboxes: vec![crate::engine::SandboxUsage {
                name: "lab".parse().unwrap(),
                runtime: None,
                agents: crate::engine::Fact::Known(agents),
                total: None,
            }],
            total: Default::default(),
            prices: crate::engine::PricesRead {
                override_file: "prices.toml".into(),
                override_read: crate::pricing::OverrideRead::Absent,
            },
        });

        let (mut device, _) = connect(&bridge, &phone);
        let mut ask = |id, since, bucket, agent: Option<&str>, offset| {
            device.send(
                id,
                FromDevice::UsageGet {
                    since: u64::try_from(since).unwrap(),
                    bucket,
                    offset,
                    sandbox: Some("lab".into()),
                    agent: agent.map(str::to_owned),
                    cost: false,
                },
            );
            device.receive()
        };

        for (id, since, bucket, reason) in [
            ("straddle", from + 3600, None, "window starts"),
            ("series", from, Some(3600), "multiple series buckets"),
        ] {
            let response = ask(id, since, bucket, None, None);
            assert!(
                matches!(&response, Some(ToDevice::Error(e))
                    if e.of.as_ref().is_some_and(|of| of.as_str() == id)
                        && e.code == ErrorCode::OperationFailed && e.message.contains(reason)),
                "{response:?}"
            );
        }
        let Some(ToDevice::UsageReport { agents, .. }) = ask("whole", from, None, None, None)
        else {
            panic!("expected a report for the entire folded span");
        };
        assert_eq!(agents.len(), 2);
        assert!(agents[0].outside);
        assert_eq!(agents[0].total.calls, 7);
        assert_eq!(agents[0].total.tokens.input, Some(42));
        assert_eq!(agents[1].total.tokens.input, Some(13));
        assert!(!agents[1].outside);

        // Put the entire span in one local day, even when it crosses UTC midnight.
        let offset =
            i32::try_from((12 - from.div_euclid(3600)).rem_euclid(24) - 12).unwrap() * 3600;
        let Some(ToDevice::UsageReport { series, sum, .. }) =
            ask("day", from, Some(86400), Some("main"), Some(offset))
        else {
            panic!("expected a series with the whole folded span in one bucket");
        };
        assert_eq!(series.len(), 1);
        assert_eq!(series[0].points.len(), 1);
        assert_eq!(series[0].points[0].calls, 7);
        assert_eq!(sum.len(), 1);
        assert_eq!(sum[0].at, u64::try_from(from).unwrap());
        assert_eq!(sum[0].tokens, Some(42));
        assert_eq!(sum[0].cost.unwrap().unpriced, 42);

        let Some(ToDevice::UsageReport { agents, .. }) =
            ask("scoped", from + 3600, Some(3600), Some("scout"), None)
        else {
            panic!("expected a report for the unaffected scope");
        };
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].total.tokens.input, Some(13));

        let Some(ToDevice::UsageReport { agents, .. }) = ask("after", at + 3600, None, None, None)
        else {
            panic!("expected a report for a window after the folded span");
        };
        assert!(agents.is_empty());

        let guest = "another@example.com";
        *bridge.whois_login.lock().unwrap() = guest.to_owned();
        *bridge.node.lock().unwrap() = "n-guest".to_owned();
        let guest_phone = paired_as(&bridge, "n-guest", guest);
        store.conversation("c-guest", "lab", "main", guest).unwrap();
        call_usage(&store, "lab/main", call("c-guest", None, 1, 21), at)
            .unwrap()
            .unwrap();
        let (mut guest_device, _) = connect_as(&bridge, &guest_phone, guest);
        guest_device.send(
            "guest",
            FromDevice::UsageGet {
                since: u64::try_from(from + 3600).unwrap(),
                bucket: Some(3600),
                offset: None,
                sandbox: Some("lab".into()),
                agent: None,
                cost: false,
            },
        );
        let Some(ToDevice::UsageReport {
            agents, outside, ..
        }) = guest_device.receive()
        else {
            panic!("expected the guest's own conversation usage");
        };
        assert!(!outside);
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].total.calls, 1);
        assert_eq!(agents[0].total.tokens.input, Some(21));
    }

    #[test]
    fn usage_with_models_combined_in_one_hour_keeps_the_series_and_unpriced_tokens() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let at = crate::bridge::store::now().div_euclid(3600) * 3600 - 3600;
        let fixture = format!(
            r#"{{"format":1,"agents":[{{"agent":"main","found":true,"hours":[
                {{"at":{at},"model":null,"model_provider":null,"folded":true,"folded_from":{at},"calls":2,"tokens":{{"input":30}}}}
            ]}}]}}"#
        );
        bridge.hub.runtime_usage.seed(&crate::engine::UsageView {
            since: crate::model::Timestamp::from_second(at).unwrap(),
            sandboxes: vec![crate::engine::SandboxUsage {
                name: "lab".parse().unwrap(),
                runtime: None,
                agents: crate::engine::Fact::Known(crate::engine::parse_usage_fixture(
                    &fixture,
                    &["main"],
                )),
                total: None,
            }],
            total: Default::default(),
            prices: crate::engine::PricesRead {
                override_file: "prices.toml".into(),
                override_read: crate::pricing::OverrideRead::Absent,
            },
        });
        let (mut device, _) = connect(&bridge, &phone);
        let since = u64::try_from(at).unwrap();
        device.send(
            "combined",
            FromDevice::UsageGet {
                since,
                bucket: Some(3600),
                offset: None,
                sandbox: Some("lab".into()),
                agent: None,
                cost: true,
            },
        );
        let Some(ToDevice::UsageReport {
            agents,
            series,
            sum,
            ..
        }) = device.receive()
        else {
            panic!("expected an hourly series for combined models");
        };
        assert_eq!(agents.len(), 1);
        assert!(agents[0].outside);
        assert_eq!(agents[0].total.calls, 2);
        assert_eq!(agents[0].total.tokens.input, Some(30));
        assert_eq!(series.len(), 1);
        assert_eq!(series[0].points.len(), 1);
        assert_eq!(sum.len(), 1);
        assert_eq!(sum[0].at, since);
        assert_eq!(sum[0].tokens, Some(30));
        assert_eq!(sum[0].cost.unwrap().unpriced, 30);
    }

    #[test]
    fn a_price_list_not_read_is_logged_once_until_its_reason_changes() {
        use crate::pricing::OverrideRead;
        let last = std::sync::Mutex::new(None);
        let refused = |why: &str| OverrideRead::Refused(why.into());
        assert_eq!(refusal_news(&last, &refused("bad")), Some("bad".to_owned()));
        assert_eq!(refusal_news(&last, &refused("bad")), None);
        assert_eq!(
            refusal_news(&last, &refused("worse")),
            Some("worse".to_owned())
        );
        // Read again, then refused for the same reason: news again.
        assert_eq!(refusal_news(&last, &OverrideRead::Absent), None);
        assert_eq!(
            refusal_news(&last, &refused("worse")),
            Some("worse".to_owned())
        );
    }

    #[test]
    fn a_device_asks_for_one_sandbox_by_the_day_and_gets_its_costs_and_its_sum() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.conversation("c-lab", "lab", "main", PERSON).unwrap();
        store
            .conversation("c-work", "work", "main", PERSON)
            .unwrap();
        let now = crate::bridge::store::now();
        let priced = |conversation: &str, model_provider: Option<&str>| CallUsage {
            model: Some("claude-opus-5-5".into()),
            model_provider: model_provider.map(str::to_owned),
            ..call(conversation, None, 1, 1_000_000)
        };
        // Through a model provider with a price, and through none named.
        call_usage(
            &store,
            "lab/main",
            priced("c-lab", Some(" anthropic ")),
            now,
        )
        .unwrap()
        .unwrap();
        call_usage(&store, "work/main", priced("c-work", None), now)
            .unwrap()
            .unwrap();
        let (mut device, _) = connect(&bridge, &phone);
        device.send(
            "u1",
            FromDevice::UsageGet {
                since: u64::try_from(now - 86_400).unwrap(),
                bucket: Some(86_400),
                offset: None,
                sandbox: Some("lab".into()),
                agent: None,
                cost: false,
            },
        );
        let Some(ToDevice::UsageReport {
            agents,
            sandboxes,
            sum,
            ..
        }) = device.receive()
        else {
            panic!("a usage report")
        };
        let expected = crate::pricing::PriceList::bundled().cost(
            Some("anthropic"),
            Some("claude-opus-5-5"),
            enclos_protocol::usage::UsageTokens {
                input: Some(1_000_000),
                cache_read: Some(1_000),
                ..Default::default()
            }
            .into(),
        );
        assert!(expected.usd_micros > 0);
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].cost, Some(expected));
        assert_eq!(sandboxes.len(), 1);
        assert_eq!(
            (sandboxes[0].sandbox.as_str(), sandboxes[0].cost),
            ("lab", expected)
        );
        assert_eq!(sum.len(), 1);
        assert_eq!(sum[0].cost, Some(expected));
        // The whole host, with costs: each sandbox's total, and no sum.
        device.send(
            "u2",
            FromDevice::UsageGet {
                since: 0,
                bucket: None,
                offset: None,
                sandbox: None,
                agent: None,
                cost: true,
            },
        );
        let Some(ToDevice::UsageReport { sandboxes, sum, .. }) = device.receive() else {
            panic!("a usage report")
        };
        assert_eq!(sandboxes.len(), 2);
        assert!(sum.is_empty());
        // Without, as an older device asks: the report it always had.
        device.send(
            "u2b",
            FromDevice::UsageGet {
                since: 0,
                bucket: None,
                offset: None,
                sandbox: None,
                agent: None,
                cost: false,
            },
        );
        let Some(ToDevice::UsageReport {
            agents: plain,
            sandboxes: none,
            ..
        }) = device.receive()
        else {
            panic!("a usage report")
        };
        assert!(none.is_empty());
        assert!(plain.iter().all(|a| a.cost.is_none()), "{plain:?}");
        // The model ran through no model provider named, and the list
        // looks for it under each: priced the same.
        assert_eq!(sandboxes[1].cost, expected);
        // An agent named without its sandbox, or a name past its bound, is
        // refused.
        for (id, sandbox, agent) in [
            ("u3", None, Some("main".to_owned())),
            ("u4", Some("x".repeat(MAX_SCOPE_CHARS + 1)), None),
            ("u5", Some(String::new()), None),
        ] {
            device.send(
                id,
                FromDevice::UsageGet {
                    since: 0,
                    bucket: None,
                    offset: None,
                    sandbox,
                    agent,
                    cost: false,
                },
            );
            assert!(
                matches!(device.receive(), Some(ToDevice::Error(ErrorBody { code: ErrorCode::BadMessage, of: Some(of), .. })) if of.as_str() == id),
                "{id}"
            );
        }
    }

    #[test]
    fn usage_over_time_is_each_agents_buckets_heaviest_first_in_the_devices_days() {
        let folder = tempfile::tempdir().unwrap();
        let store = Store::open(&folder.path().join("app.db")).unwrap();
        let alice = "alice@example.com";
        store.conversation("c-a", "lab", "a", alice).unwrap();
        store.conversation("c-b", "lab", "b", alice).unwrap();
        // 2027-01-15 08:00 UTC.
        let now: i64 = 1_800_000_000;
        let hour = 3_600;
        let day = 86_400;
        for (agent, c, at, input) in [
            ("lab/a", "c-a", now - 25 * hour, 100),
            ("lab/a", "c-a", now - 60, 10),
            ("lab/b", "c-b", now - 3 * hour, 5),
        ] {
            call_usage(&store, agent, call(c, None, 1, input), at)
                .unwrap()
                .unwrap();
        }
        store
            .add_agent_usage(
                "lab/c",
                now - 2 * hour,
                1,
                enclos_protocol::usage::UsageTokens {
                    input: Some(5_000),
                    ..Default::default()
                },
            )
            .unwrap();
        let tokens = |s: &enclos_protocol::usage::UsageSeries| {
            s.points.iter().map(|p| p.tokens).collect::<Vec<_>>()
        };
        // UTC days, the person's conversations alone.
        let series = store.usage_series(alice, 0, false, 86_400, 0).unwrap();
        let names: Vec<&str> = series.iter().map(|s| s.agent.as_str()).collect();
        // c-a's calls each carry 1,000 cache reads beside their input.
        assert_eq!(names, ["lab/a", "lab/b"]);
        assert_eq!(tokens(&series[0]), [Some(1_100), Some(1_010)]);
        assert!(series[0].points.iter().all(|p| p.at % 86_400 == 0));
        assert_eq!(
            series[0].points[1].at,
            u64::try_from(now / day * day).unwrap()
        );
        // With the calls outside the app, the routine's agent leads.
        let all = store.usage_series(alice, 0, true, 86_400, 0).unwrap();
        assert_eq!(all[0].agent, "lab/c");
        // A device 9 hours west of UTC: its days start at 09:00 UTC, and
        // 08:00 UTC is still its yesterday.
        let west = store
            .usage_series(alice, 0, false, 86_400, -9 * 3_600)
            .unwrap();
        assert!(west[0].points.iter().all(|p| p.at % 86_400 == 9 * 3_600));
        // By the hour, since a time: the hours that saw a call.
        let hours = store
            .usage_series(alice, now - 4 * hour, false, 3_600, 0)
            .unwrap();
        assert_eq!(hours.iter().map(|s| s.points.len()).sum::<usize>(), 2);
    }

    #[test]
    fn a_device_is_refused_a_series_longer_than_one_holds_or_an_offset_past_14_hours() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        let now = u64::try_from(crate::bridge::store::now()).unwrap();
        for (id, since, bucket, offset) in [
            // A week by the hour: 169 buckets.
            ("u1", now - 7 * 86_400, 3_600, 0),
            ("u2", now - 86_400, 86_400, 15 * 3_600),
            ("u3", now - 86_400, 86_400, -15 * 3_600),
        ] {
            device.send(
                id,
                FromDevice::UsageGet {
                    since,
                    bucket: Some(bucket),
                    offset: Some(offset),
                    sandbox: None,
                    agent: None,
                    cost: false,
                },
            );
            assert!(
                matches!(device.receive(), Some(ToDevice::Error(ErrorBody { code: ErrorCode::BadMessage, of: Some(of), .. })) if of.as_str() == id),
                "{id}"
            );
        }
        // A day by the hour, and a month by the day, fit.
        for (id, since, bucket) in [
            ("u4", now - 86_400, 3_600),
            ("u5", now - 30 * 86_400, 86_400),
        ] {
            device.send(
                id,
                FromDevice::UsageGet {
                    since,
                    bucket: Some(bucket),
                    offset: Some(14 * 3_600),
                    sandbox: None,
                    agent: None,
                    cost: false,
                },
            );
            assert!(
                matches!(device.receive(), Some(ToDevice::UsageReport { of, .. }) if of.as_str() == id),
                "{id}"
            );
        }
    }

    #[test]
    fn with_series_a_report_lists_the_heaviest_agents_in_name_order() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        let now = crate::bridge::store::now();
        let cap = enclos_protocol::usage::MAX_REPORT_AGENTS_WITH_SERIES;
        // The lightest is a00, the heaviest a50.
        for i in 0..=cap {
            let agent = format!("a{i:02}");
            store
                .conversation(&format!("c-{agent}"), "lab", &agent, PERSON)
                .unwrap();
            let input = 1 + u64::try_from(i).unwrap();
            call_usage(
                &store,
                &format!("lab/{agent}"),
                call(&format!("c-{agent}"), None, 1, input),
                now,
            )
            .unwrap()
            .unwrap();
        }
        let (mut device, _) = connect(&bridge, &phone);
        let since = u64::try_from(now - 3_600).unwrap();
        for (id, bucket, listed) in [("u1", Some(3_600), cap), ("u2", None, cap + 1)] {
            device.send(
                id,
                FromDevice::UsageGet {
                    since,
                    bucket,
                    offset: None,
                    sandbox: None,
                    agent: None,
                    cost: false,
                },
            );
            let Some(ToDevice::UsageReport { agents, .. }) = device.receive() else {
                panic!("a usage report")
            };
            assert_eq!(agents.len(), listed, "{id}");
            assert!(agents.windows(2).all(|w| w[0].agent < w[1].agent), "{id}");
            assert_eq!(
                agents.iter().any(|a| a.agent == "lab/a00"),
                bucket.is_none(),
                "{id}: the lightest is the one left out"
            );
        }
    }

    #[test]
    fn hours_are_the_hours_whatever_the_offset_and_days_start_at_its_midnight() {
        let folder = tempfile::tempdir().unwrap();
        let store = Store::open(&folder.path().join("app.db")).unwrap();
        store.conversation("c-a", "lab", "a", PERSON).unwrap();
        // 2027-01-15 08:00 UTC, and 18:00 UTC: 23:30 at +5:30, still the 15th.
        let morning: i64 = 1_800_000_000;
        let evening = morning + 10 * 3_600;
        for at in [morning, evening, evening + 3_600] {
            call_usage(&store, "lab/a", call("c-a", None, 1, 1), at)
                .unwrap()
                .unwrap();
        }
        let india = 5 * 3_600 + 1_800;
        let hours = store.usage_series(PERSON, 0, false, 3_600, india).unwrap();
        let at: Vec<u64> = hours[0].points.iter().map(|p| p.at).collect();
        assert!(at.iter().all(|a| a % 3_600 == 0), "{at:?}");
        let days = store.usage_series(PERSON, 0, false, 86_400, india).unwrap();
        let calls: Vec<u64> = days[0].points.iter().map(|p| p.calls).collect();
        // 08:00 and 18:00 UTC on the 15th there; 19:00 UTC is its 16th.
        assert_eq!(calls, [2, 1]);
        assert!(days[0].points.iter().all(|p| (p.at + 19_800) % 86_400 == 0));
    }

    #[test]
    fn calls_outside_the_app_add_up_by_the_hour_and_old_ones_go() {
        let folder = tempfile::tempdir().unwrap();
        let store = Store::open(&folder.path().join("app.db")).unwrap();
        let now: i64 = 1_800_000_000;
        let tokens = |input| enclos_protocol::usage::UsageTokens {
            input: Some(input),
            ..Default::default()
        };
        store.add_agent_usage("lab/a", now, 1, tokens(10)).unwrap();
        store
            .add_agent_usage("lab/a", now + 60, 2, tokens(5))
            .unwrap();
        let total = store.usage_since(PERSON, 0, true).unwrap();
        assert_eq!(total[0].1.calls, 3);
        assert_eq!(total[0].1.tokens.input, Some(15));
        // A call past the days kept drops what came before them.
        let later = now + (crate::bridge::store::AGENT_USAGE_DAYS + 1) * 86_400;
        store.add_agent_usage("lab/a", later, 1, tokens(1)).unwrap();
        let total = store.usage_since(PERSON, 0, true).unwrap();
        assert_eq!(total[0].1.tokens.input, Some(1));
        // A point with no counted token says so, not 0.
        store
            .add_agent_usage("lab/b", later, 1, Default::default())
            .unwrap();
        let series = store.usage_series(PERSON, 0, true, 86_400, 0).unwrap();
        let b = series.iter().find(|s| s.agent == "lab/b").unwrap();
        assert_eq!(b.points[0].tokens, None);
        // Which agents report them: as their plugins said last.
        store.set_reports_outside("lab/a", true).unwrap();
        store.set_reports_outside("lab/b", true).unwrap();
        store.set_reports_outside("lab/b", false).unwrap();
        assert_eq!(store.outside_reporters().unwrap(), ["lab/a"]);
    }

    #[test]
    fn a_series_keeps_the_heaviest_agents_and_their_latest_buckets() {
        let folder = tempfile::tempdir().unwrap();
        let store = Store::open(&folder.path().join("app.db")).unwrap();
        let now: i64 = 1_800_000_000;
        let max = enclos_protocol::usage::MAX_SERIES;
        for i in 0..max + 2 {
            let agent = format!("a{i}");
            store
                .conversation(&format!("c-{agent}"), "lab", &agent, PERSON)
                .unwrap();
            let input = 1 + u64::try_from(i).unwrap();
            call_usage(
                &store,
                &format!("lab/{agent}"),
                call(&format!("c-{agent}"), None, 1, input),
                now,
            )
            .unwrap()
            .unwrap();
        }
        let series = store.usage_series(PERSON, 0, false, 3_600, 0).unwrap();
        assert_eq!(series.len(), max);
        assert_eq!(series[0].agent, format!("lab/a{}", max + 1));
        // One agent busy every hour for longer than a series holds.
        let points = enclos_protocol::usage::MAX_POINTS;
        for h in 0..points + 10 {
            let at = now - i64::try_from(h).unwrap() * 3_600;
            call_usage(&store, "lab/a0", call("c-a0", None, 1, 1_000_000), at)
                .unwrap()
                .unwrap();
        }
        let series = store.usage_series(PERSON, 0, false, 3_600, 0).unwrap();
        let busy = &series[0];
        assert_eq!(busy.agent, "lab/a0");
        assert_eq!(busy.points.len(), points);
        assert_eq!(
            busy.points.last().unwrap().at,
            u64::try_from(now / 3_600 * 3_600).unwrap()
        );
        assert!(busy.points.windows(2).all(|w| w[0].at < w[1].at));
    }

    #[test]
    fn a_device_gets_series_and_the_calls_outside_the_app_only_as_the_hosts_person() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.conversation("c-mine", "lab", "main", PERSON).unwrap();
        let now = crate::bridge::store::now();
        call_usage(&store, "lab/main", call("c-mine", None, 1, 10), now)
            .unwrap()
            .unwrap();
        store
            .add_agent_usage(
                "lab/main",
                now,
                2,
                enclos_protocol::usage::UsageTokens {
                    input: Some(500),
                    ..Default::default()
                },
            )
            .unwrap();
        fn ask(device: &mut PhoneLink, id: &str, bucket: Option<u32>) -> Option<ToDevice> {
            let since = u64::try_from(crate::bridge::store::now() - 2 * 86_400).unwrap();
            device.send(
                id,
                FromDevice::UsageGet {
                    since,
                    bucket,
                    offset: Some(3_600),
                    sandbox: None,
                    agent: None,
                    cost: false,
                },
            );
            device.receive()
        }
        store.set_reports_outside("lab/main", true).unwrap();
        store.set_host(PERSON).unwrap();
        let (mut device, _) = connect(&bridge, &phone);
        let Some(ToDevice::UsageReport {
            agents,
            outside,
            bucket,
            series,
            ..
        }) = ask(&mut device, "u1", Some(86_400))
        else {
            panic!("a usage report")
        };
        assert!(outside);
        // Its plugin reports its calls outside the app: counted, and said.
        assert!(agents[0].outside);
        assert_eq!(bucket, Some(86_400));
        assert_eq!(agents[0].total.tokens.input, Some(510));
        assert_eq!(agents[0].total.calls, 3);
        assert_eq!(series.len(), 1);
        assert_eq!(series[0].points.iter().map(|p| p.calls).sum::<u64>(), 3);
        // Without a bucket, no series.
        assert!(
            matches!(ask(&mut device, "u2", None), Some(ToDevice::UsageReport { series, .. }) if series.is_empty())
        );
        // A bucket it does not offer is refused, saying so.
        assert!(
            matches!(ask(&mut device, "u3", Some(60)), Some(ToDevice::Error(ErrorBody { code: ErrorCode::BadMessage, of: Some(of), .. })) if of.as_str() == "u3")
        );
        // Another person is the host's: the conversations' alone.
        store.set_host("another@example.com").unwrap();
        let (mut device, _) = connect(&bridge, &phone);
        device.send(
            "u4",
            FromDevice::UsageGet {
                since: u64::try_from(now - 3_600).unwrap(),
                bucket: Some(3_600),
                offset: None,
                sandbox: None,
                agent: None,
                cost: false,
            },
        );
        let Some(ToDevice::UsageReport {
            agents,
            outside,
            series,
            ..
        }) = device.receive()
        else {
            panic!("a usage report")
        };
        assert!(!outside);
        assert!(!agents[0].outside);
        assert_eq!(agents[0].total.tokens.input, Some(10));
        // Nor in its series: the conversation's one call alone.
        assert_eq!(series[0].points.iter().map(|p| p.calls).sum::<u64>(), 1);
    }

    #[test]
    fn usage_over_a_window_sums_each_agents_hours_since_then_for_its_owner_alone() {
        let folder = tempfile::tempdir().unwrap();
        let store = Store::open(&folder.path().join("app.db")).unwrap();
        store
            .conversation("c-a", "lab", "a", "alice@example.com")
            .unwrap();
        store
            .conversation("c-a2", "lab", "a", "alice@example.com")
            .unwrap();
        store
            .conversation("c-b", "lab", "b", "alice@example.com")
            .unwrap();
        store
            .conversation("c-bob", "lab", "a", "bob@example.com")
            .unwrap();
        let now: i64 = 1_800_000_000;
        let day = 24 * 3600;
        for (agent, conversation, at, input) in [
            ("lab/a", "c-a", now - 40 * day, 1_000),
            ("lab/a", "c-a", now - 2 * day, 100),
            ("lab/a", "c-a", now - 60, 10),
            ("lab/a", "c-a2", now - 30, 1),
            ("lab/b", "c-b", now - 3 * 3600, 5),
            ("lab/a", "c-bob", now, 7),
        ] {
            call_usage(&store, agent, call(conversation, None, 1, input), at)
                .unwrap()
                .unwrap();
        }
        let input = |since: i64| -> Vec<(String, Option<u64>, u64)> {
            store
                .usage_since("alice@example.com", since, false)
                .unwrap()
                .into_iter()
                .map(|(agent, t)| (agent, t.tokens.input, t.calls))
                .collect()
        };
        // The last hour: both of lab/a's conversations, from the hour that
        // holds the window's start.
        assert_eq!(input(now - 3600), [("lab/a".into(), Some(11), 2)]);
        // The last day: lab/b too; the last week: lab/a's call two days
        // ago; all time: everything, and never bob's conversation.
        assert_eq!(
            input(now - day),
            [("lab/a".into(), Some(11), 2), ("lab/b".into(), Some(5), 1)]
        );
        assert_eq!(input(now - 7 * day)[0], ("lab/a".into(), Some(111), 3));
        assert_eq!(input(0)[0], ("lab/a".into(), Some(1_111), 4));
        // A conversation's own total is all of its hours.
        assert_eq!(
            store.usage("c-a").unwrap().unwrap().tokens.input,
            Some(1_110)
        );
    }

    #[test]
    fn a_usage_report_is_bounded_and_its_model_shows_its_hidden_characters() {
        let folder = tempfile::tempdir().unwrap();
        let store = Store::open(&folder.path().join("app.db")).unwrap();
        store
            .conversation("c-a", "lab", "a", "alice@example.com")
            .unwrap();
        let huge = "x".repeat(70_000);
        let (_, update) = call_usage_now(
            &store,
            "lab/a",
            call("c-a", Some(&huge), u32::MAX, u64::MAX),
        )
        .unwrap()
        .unwrap();
        assert_eq!(update.call.calls, MAX_CALLS);
        assert_eq!(
            update.call.tokens.input,
            Some(enclos_protocol::usage::MAX_CALL_TOKENS)
        );
        assert_eq!(
            update.call.model.as_deref().map(|m| m.chars().count()),
            Some(MAX_MODEL_CHARS)
        );
        let (_, shown) = call_usage_now(&store, "lab/a", call("c-a", Some("gp\u{202E}t\nx"), 1, 1))
            .unwrap()
            .unwrap();
        assert_eq!(shown.call.model.as_deref(), Some("gp⟨U+202E⟩t x"));
        // A total no message could reach overflows nothing.
        for _ in 0..3 {
            call_usage_now(&store, "lab/a", call("c-a", None, u32::MAX, u64::MAX)).unwrap();
        }
        let total = store.usage("c-a").unwrap().unwrap();
        assert_eq!(total.calls, 1 + 4 * u64::from(MAX_CALLS));
        assert_eq!(
            total.tokens.input,
            Some(1 + 4 * enclos_protocol::usage::MAX_CALL_TOKENS)
        );
    }

    #[test]
    fn a_device_that_goes_away_is_a_disconnection_not_an_error() {
        use std::io::{Error, ErrorKind};
        use tungstenite::error::ProtocolError::ResetWithoutClosingHandshake;
        let gone = [
            tungstenite::Error::Protocol(ResetWithoutClosingHandshake),
            tungstenite::Error::ConnectionClosed,
            tungstenite::Error::Io(Error::from(ErrorKind::ConnectionReset)),
            tungstenite::Error::Io(Error::from(ErrorKind::BrokenPipe)),
            tungstenite::Error::Io(Error::from(ErrorKind::UnexpectedEof)),
        ];
        for e in gone {
            assert_eq!(ended(e), GONE);
        }
        let other = ended(tungstenite::Error::Io(Error::from(
            ErrorKind::PermissionDenied,
        )));
        assert_ne!(other, GONE);
        assert_ne!(other, CLOSED);
    }
    /// The code and `of` of an `error`, or a panic naming what came.
    pub(super) fn error_of(message: Option<ToDevice>) -> (ErrorCode, Option<String>) {
        match message {
            Some(ToDevice::Error(error)) => (error.code, error.of.map(|of| of.as_str().to_owned())),
            other => panic!("not an error: {other:?}"),
        }
    }

    #[test]
    fn a_message_the_bridge_cannot_use_is_answered_and_the_connection_goes_on() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut device, first) = connect(&bridge, &phone);
        assert!(matches!(first, Some(ToDevice::Authenticated { .. })));
        // A type of a newer app: answered, and otherwise ignored
        device.send_raw(br#"{"v":1,"type":"something.newer","id":"newer-1"}"#);
        assert_eq!(
            error_of(device.receive()),
            (ErrorCode::UnknownType, Some("newer-1".to_owned()))
        );
        // A known type with a field missing
        device.send_raw(br#"{"v":1,"type":"message.send","id":"bad-1"}"#);
        assert_eq!(
            error_of(device.receive()),
            (ErrorCode::BadMessage, Some("bad-1".to_owned()))
        );
        // Not JSON: no id to name
        device.send_raw(b"not json");
        assert_eq!(error_of(device.receive()), (ErrorCode::BadMessage, None));
        // A text frame: a message comes in a binary frame
        device
            .socket
            .send(Message::Text(
                r#"{"v":1,"type":"runtimes","id":"text-1"}"#.into(),
            ))
            .unwrap();
        assert_eq!(error_of(device.receive()), (ErrorCode::BadMessage, None));
        // The connection goes on
        device.send("catalog", FromDevice::Runtimes);
        assert!(matches!(
            device.receive(),
            Some(ToDevice::RuntimesList { .. })
        ));
        // A version the bridge does not speak is answered, then ends it
        device.send_raw(br#"{"v":2,"type":"auth","id":"v-2"}"#);
        assert_eq!(
            error_of(device.receive()),
            (ErrorCode::Version, Some("v-2".to_owned()))
        );
        assert_eq!(device.receive(), None);
    }

    #[test]
    fn a_verified_preview_request_over_its_size_is_refused_by_its_id() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut device, first) = connect(&bridge, &phone);
        assert!(matches!(first, Some(ToDevice::Authenticated { .. })));
        let filled = |id: &str, size: usize| {
            let request = format!(
                r#"{{"v":1,"id":"{id}","type":"host.update.verified_preview","target":"dev"}}"#
            );
            request.clone() + &" ".repeat(size - request.len())
        };
        // Read, then refused for the capability this device did not name
        device.send_raw(filled("size-1", 4096).as_bytes());
        assert_eq!(
            error_of(device.receive()),
            (ErrorCode::Unsupported, Some("size-1".to_owned()))
        );
        device.send_raw(filled("size-2", 4097).as_bytes());
        let Some(ToDevice::Error(error)) = device.receive() else {
            panic!("not an error");
        };
        assert_eq!(
            serde_json::to_value(&error).unwrap(),
            serde_json::json!({
                "of": "size-2",
                "code": "bad_message",
                "message": "bad message: host update message exceeds 4096 bytes",
            })
        );
        // An id that is not one a message can have is not given back
        device.send_raw(filled(&"x".repeat(129), 4097).as_bytes());
        assert_eq!(error_of(device.receive()), (ErrorCode::BadMessage, None));
        // The connection goes on
        device.send_raw(filled("size-3", 4096).as_bytes());
        assert_eq!(
            error_of(device.receive()),
            (ErrorCode::Unsupported, Some("size-3".to_owned()))
        );
    }

    #[test]
    fn a_first_message_the_bridge_cannot_use_is_answered_and_refused() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let mut device = handshake(&bridge, &phone.noise_private, PERSON).expect("no handshake");
        device.send_raw(br#"{"v":1,"type":"auth","id":"auth-1"}"#);
        assert_eq!(
            error_of(device.receive()),
            (ErrorCode::BadMessage, Some("auth-1".to_owned()))
        );
        assert_eq!(device.receive(), None);
        assert!(
            refusal(&bridge).starts_with("the first message is not one the bridge can use"),
            "{}",
            refusal(&bridge)
        );
    }

    #[test]
    fn a_first_message_with_a_key_or_signature_that_is_not_base64_is_answered_and_refused() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        // An `auth` from a known device, its `sig` not base64
        let mut device = handshake(&bridge, &phone.noise_private, PERSON).expect("no handshake");
        device.send(
            "auth-1",
            FromDevice::Auth {
                device: phone.id.clone(),
                sig: "not base64!".to_owned(),
                capabilities: Vec::new(),
            },
        );
        assert_eq!(
            error_of(device.receive()),
            (ErrorCode::BadMessage, Some("auth-1".to_owned()))
        );
        assert_eq!(device.receive(), None);
        let why = refusal(&bridge);
        assert!(
            why.starts_with("the first message is not one the bridge can use"),
            "{why}"
        );
        assert!(why.contains("sig"), "{why}");
        // A `pair.request`, its `proof` not base64
        let store = Store::open(&bridge.store).unwrap();
        store.add_pairing(b"code-1", now() + 300).unwrap();
        let noise = generate_keypair().unwrap();
        let mut device = handshake(&bridge, &noise.private, PERSON).expect("no handshake");
        device.send(
            "pair-1",
            FromDevice::PairRequest {
                name: "Pixel".to_owned(),
                device_key: encode(b"key"),
                proof: "not base64!".to_owned(),
                sig: encode(b"sig"),
                push: None,
            },
        );
        assert_eq!(
            error_of(device.receive()),
            (ErrorCode::BadMessage, Some("pair-1".to_owned()))
        );
        assert_eq!(device.receive(), None);
        let why = refusal(&bridge);
        assert!(why.contains("proof"), "{why}");
        // The code is still there for its device
        assert_eq!(store.open_pairings().unwrap(), [b"code-1".to_vec()]);
    }

    #[test]
    fn a_pending_native_delete_does_not_block_sync_pings_or_duplicate_the_receipt() {
        pending_delete_completion(true);
    }

    #[test]
    fn a_pending_native_delete_idle_completion_records_silence() {
        pending_delete_completion(false);
    }

    fn pending_delete_line(
        reader: &mut impl std::io::BufRead,
        line: &mut String,
        phase: &str,
    ) -> Result<(), String> {
        match reader.read_line(line) {
            Ok(0) => Err(format!("{phase}: EOF")),
            Ok(_) => Ok(()),
            Err(e) => Err(format!("{phase}: io::Error {e:?}")),
        }
    }

    // Only these two exact tests run in a child: every detached Bridge writer
    // dies with that process. The parent alone owns the temporary directory.
    struct PendingDeleteChild {
        root: Option<tempfile::TempDir>,
        child: Option<std::process::Child>,
    }

    impl PendingDeleteChild {
        fn poll(&mut self, bound: Duration) -> std::io::Result<Option<std::process::ExitStatus>> {
            let deadline = std::time::Instant::now() + bound;
            loop {
                match self.child.as_mut().unwrap().try_wait()? {
                    Some(status) => {
                        self.child = None;
                        return Ok(Some(status));
                    }
                    None if std::time::Instant::now() >= deadline => return Ok(None),
                    None => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        }

        fn retain(&mut self) -> Option<std::path::PathBuf> {
            self.root.take().map(tempfile::TempDir::keep)
        }
    }

    impl Drop for PendingDeleteChild {
        fn drop(&mut self) {
            if self.child.is_some() {
                // Transfer ownership BEFORE any fallible diagnostic or drain.
                let retained = self.retain();
                let kill = self.child.as_mut().unwrap().kill();
                let drain = self.poll(Duration::from_secs(5));
                let diagnostics = retained
                    .as_ref()
                    .map(|path| std::fs::read_to_string(path.join("child.log")));
                let cleanup = if matches!(drain, Ok(Some(_))) {
                    retained.as_ref().map(std::fs::remove_dir_all)
                } else {
                    None
                };
                // Ignore diagnostic write errors during unwind.
                let _ = writeln!(
                    std::io::stderr(),
                    "pending-delete unwind root={retained:?} kill={kill:?} drain={drain:?} diagnostics={diagnostics:?} cleanup={cleanup:?}"
                );
            }
        }
    }

    fn pending_delete_process(keep_alive: bool) -> std::path::PathBuf {
        const ROOT: &str = "ENCLOS_PENDING_DELETE_CHILD_ROOT";
        let control = std::env::var("ENCLOS_PENDING_DELETE_CONTROL").unwrap_or_default();
        if let Some(root) = std::env::var_os(ROOT) {
            match control.as_str() {
                "setup-failure" => panic!("controlled setup failure before Bridge construction"),
                "unknown-drain" => return std::path::PathBuf::new(),
                _ => return root.into(),
            }
        }
        if control == "read-seam" {
            let (input, peer) = UnixStream::pair().unwrap();
            input.set_nonblocking(true).unwrap();
            let mut reader = BufReader::new(input);
            let error =
                pending_delete_line(&mut reader, &mut String::new(), "forced read").unwrap_err();
            assert!(
                error.contains("io::Error") && error.contains("WouldBlock"),
                "{error}"
            );
            drop(peer);
            let eof =
                pending_delete_line(&mut reader, &mut String::new(), "forced read").unwrap_err();
            assert_eq!(eof, "forced read: EOF");
            eprintln!("forced read error={error}; eof={eof}");
            return std::path::PathBuf::new();
        }
        let root = tempfile::tempdir().unwrap();
        let path = root.path().to_owned();
        let output = path.join("child.log");
        let file = std::fs::File::create(&output).unwrap();
        let mut owned = PendingDeleteChild {
            root: Some(root),
            child: None,
        };
        let test = if keep_alive {
            "bridge::server::connection_end_tests::a_pending_native_delete_does_not_block_sync_pings_or_duplicate_the_receipt"
        } else {
            "bridge::server::connection_end_tests::a_pending_native_delete_idle_completion_records_silence"
        };
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", test, "--nocapture", "--test-threads=1"])
            .env(ROOT, &path)
            .stdout(file.try_clone().unwrap())
            .stderr(file);
        owned.child = Some(crate::lifecycle::marker::spawn_unmarked(&mut command).unwrap());
        if control == "parent-unwind" {
            let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                let _owned = owned;
                panic!("controlled parent unwind");
            }));
            assert!(unwind.is_err());
            assert!(
                !path.exists(),
                "unwind guard retained root; inspect drain diagnostics"
            );
            return std::path::PathBuf::new();
        }
        let primary = if control == "unknown-drain" {
            Err(std::io::Error::other("controlled unknown primary wait"))
        } else {
            owned.poll(Duration::from_secs(30))
        };
        let mut kill = None;
        let mut drain = None;
        let reaped = matches!(primary, Ok(Some(_)));
        let retained = if !reaped {
            let retained = owned.retain();
            kill = Some(owned.child.as_mut().unwrap().kill());
            drain = Some(if control == "unknown-drain" {
                Err(std::io::Error::other("controlled unknown drain"))
            } else {
                owned.poll(Duration::from_secs(5))
            });
            retained
        } else {
            None
        };
        let diagnostics = std::fs::read_to_string(&output);
        let cleanup = if reaped {
            owned.root.take().unwrap().close()
        } else if matches!(drain, Some(Ok(Some(_)))) {
            std::fs::remove_dir_all(&path)
        } else {
            if control == "unknown-drain" {
                assert!(path.exists());
                eprintln!(
                    "controlled unknown drain: root retained {path:?}; primary={primary:?} kill={kill:?} drain={drain:?}"
                );
                let actual = owned.poll(Duration::from_secs(5));
                assert!(matches!(actual, Ok(Some(_))), "{actual:?}");
                let diagnostics = std::fs::read_to_string(&output);
                let cleanup = std::fs::remove_dir_all(&path);
                eprintln!(
                    "controlled eventual positive reap={actual:?} diagnostics={diagnostics:?} cleanup={cleanup:?}"
                );
                cleanup.unwrap();
                assert!(!path.exists());
                return std::path::PathBuf::new();
            }
            // Drop must not attempt another drain or delete unknown live data.
            owned.child = None;
            Err(std::io::Error::other("child drain unknown; root retained"))
        };
        eprintln!(
            "pending-delete root={path:?} primary={primary:?} kill={kill:?} drain={drain:?} retained={retained:?} cleanup={cleanup:?} diagnostics={diagnostics:?}"
        );
        if matches!(control.as_str(), "setup-failure" | "assertion-failure") {
            assert!(
                matches!(primary, Ok(Some(status)) if !status.success()),
                "{primary:?}"
            );
            cleanup.unwrap();
            assert!(!path.exists());
            eprintln!("controlled failure positively reaped; root absent {path:?}");
            return std::path::PathBuf::new();
        }
        assert!(
            matches!(primary, Ok(Some(status)) if status.success()),
            "child failed: {primary:?}"
        );
        cleanup.unwrap();
        assert!(!path.exists(), "root remains after positive reap");
        // Empty path is the parent-only completion sentinel.
        std::path::PathBuf::new()
    }

    // One synthetic plugin connection, one authenticated device generation.
    // The completion gate deliberately crosses the fixture's 600ms silence
    // limit. It is a controlled schedule, not a production timeout change.
    fn pending_delete_completion(keep_alive: bool) {
        use std::net::Shutdown;
        use std::time::Instant;

        struct Owned {
            release: std::sync::mpsc::Sender<()>,
            done: std::sync::mpsc::Sender<()>,
            plugin: Arc<Mutex<Option<UnixStream>>>,
            device: Option<TcpStream>,
            worker: Option<std::thread::JoinHandle<()>>,
            error: Option<std::sync::mpsc::Receiver<Result<(), String>>>,
        }
        impl Drop for Owned {
            fn drop(&mut self) {
                let _ = self.release.send(());
                let _ = self.done.send(());
                if let Some(socket) = &self.device {
                    let _ = socket.shutdown(Shutdown::Both);
                }
                if let Some(socket) = self.plugin.lock().unwrap().as_ref() {
                    let _ = socket.shutdown(Shutdown::Both);
                }
                if let Some(worker) = self.worker.take() {
                    let result = worker.join();
                    if std::thread::panicking() {
                        if result.is_err() {
                            eprintln!("pending-delete: plugin also panicked during unwind");
                        }
                    } else {
                        result.unwrap();
                    }
                }
                if let Some(error) = self.error.take() {
                    let diagnostic = error.recv_timeout(Duration::from_secs(1));
                    let _ = writeln!(
                        std::io::stderr(),
                        "pending-delete worker during unwind: {diagnostic:?}"
                    );
                }
            }
        }

        let root = pending_delete_process(keep_alive);
        if root.as_os_str().is_empty() {
            return;
        }
        let started = Instant::now();
        let bridge = bridge_with(&root, Duration::from_millis(600));
        if std::env::var("ENCLOS_PENDING_DELETE_CONTROL").as_deref() == Ok("assertion-failure") {
            assert_eq!(
                1, 2,
                "controlled assertion failure with detached Bridge writers"
            );
        }

        let listener = UnixListener::bind(&bridge.socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (waiting, wait) = channel();
        let (release, released) = channel();
        let (done, finished) = channel();
        let plugin = Arc::new(Mutex::new(None));
        let mut owned = Owned {
            release,
            done,
            plugin: Arc::clone(&plugin),
            device: None,
            worker: None,
            error: None,
        };
        let (errors, error) = channel();
        owned.error = Some(error);
        owned.worker = Some(std::thread::spawn(move || {
            let result = (|| -> Result<(), String> {
                let deadline = Instant::now() + Duration::from_secs(5);
                let stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if Instant::now() >= deadline {
                                return Err("accept: deadline elapsed".into());
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => return Err(format!("accept: {e:?}")),
                    }
                };
                stream
                    .set_nonblocking(false)
                    .map_err(|e| format!("blocking mode: {e:?}"))?;
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .map_err(|e| format!("read timeout: {e:?}"))?;
                stream
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .map_err(|e| format!("write timeout: {e:?}"))?;
                *plugin.lock().unwrap() = Some(
                    stream
                        .try_clone()
                        .map_err(|e| format!("plugin clone: {e:?}"))?,
                );
                let mut out = stream
                    .try_clone()
                    .map_err(|e| format!("plugin clone: {e:?}"))?;
                let mut lines = BufReader::new(stream);
                let mut line = String::new();
                pending_delete_line(&mut lines, &mut line, "hello read")?;
                out.write_all(&encode_line(&Envelope::new(
                    MessageId::new("hello").unwrap(),
                    FromPlugin::Hello {
                        runtime: "hermes".into(),
                        agent: "main".into(),
                        capabilities: vec![Capability::ConversationDelete],
                    },
                )))
                .map_err(|e| format!("hello write: {e:?}"))?;
                loop {
                    line.clear();
                    pending_delete_line(&mut lines, &mut line, "delete read")?;
                    let packet = decode_from_bridge(line.as_bytes())
                        .map_err(|e| format!("delete decode: {e:?}"))?;
                    if let FromBridge::Delete { .. } = packet.body {
                        waiting
                            .send(())
                            .map_err(|e| format!("waiting gate: {e:?}"))?;
                        if released.recv_timeout(Duration::from_secs(5)).is_err() {
                            return Err("release gate: timeout/disconnected".into());
                        }
                        eprintln!(
                            "pending-delete keep_alive={keep_alive} gate released at {:?}",
                            started.elapsed()
                        );
                        // Bounded stand-in gate: the main thread can keep the same
                        // socket active, or observe SILENT, before confirming native work.
                        let _ = finished.recv_timeout(Duration::from_millis(900));
                        eprintln!(
                            "pending-delete native confirmation at {:?}",
                            started.elapsed()
                        );
                        out.write_all(&encode_line(&Envelope::new(
                            MessageId::new("native-ack").unwrap(),
                            FromPlugin::Ack { of: packet.id },
                        )))
                        .map_err(|e| format!("native ACK write: {e:?}"))?;
                        let _ = finished.recv_timeout(Duration::from_secs(5));
                        return Ok(());
                    }
                }
            })();
            let _ = errors.send(result);
        }));
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        owned.device = Some(device.socket.get_ref().try_clone().unwrap());
        let store = Store::open(&bridge.store).unwrap();
        store
            .conversation("c-live-delete", "lab", "main", PERSON)
            .unwrap();
        device.send(
            "delete-live",
            FromDevice::ConversationDelete {
                conversation: ConversationId::new("c-live-delete").unwrap(),
            },
        );
        if let Err(gate) = wait.recv_timeout(Duration::from_secs(3)) {
            let diagnostic = owned
                .error
                .take()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
            panic!("pending-delete waiting gate: {gate:?}; worker: {diagnostic:?}");
        }
        // Remain pending beyond the silence threshold while this SAME socket
        // keeps sending pings and receiving ordinary sync responses.
        for _ in 0..5 {
            device.socket.send(Message::Ping(vec![1].into())).unwrap();
            device.send(
                "sync-pending",
                FromDevice::Sync {
                    since: 0,
                    open_items: false,
                },
            );
            loop {
                match device.receive() {
                    Some(ToDevice::Synced { .. }) => break,
                    Some(_) => {}
                    None => panic!("the pending deletion blocked this socket's sync"),
                }
            }
            std::thread::sleep(Duration::from_millis(160));
        }
        assert!(store.conversation_info("c-live-delete").unwrap().is_some());
        eprintln!(
            "pending-delete pending checks complete at {:?}",
            started.elapsed()
        );
        owned.release.send(()).unwrap();
        device
            .socket
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut last_ping = Instant::now() - Duration::from_millis(160);
        let mut deleted = 0;
        let mut acked = false;
        let mut ended = false;
        while Instant::now() < deadline {
            if keep_alive && last_ping.elapsed() >= Duration::from_millis(160) {
                device.socket.send(Message::Ping(vec![2].into())).unwrap();
                last_ping = Instant::now();
            }
            let body = match device.socket.read() {
                Ok(Message::Binary(bytes)) => {
                    let plain = device.session.decrypt(&bytes).unwrap();
                    decode_to_device(&plain).unwrap().body
                }
                Ok(Message::Close(frame)) => {
                    eprintln!(
                        "pending-delete raw Close={frame:?} at {:?}",
                        started.elapsed()
                    );
                    ended = true;
                    break;
                }
                Ok(_) => continue,
                Err(tungstenite::Error::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    eprintln!("pending-delete raw error={e:?} at {:?}", started.elapsed());
                    ended = true;
                    break;
                }
            };
            eprintln!("pending-delete body={body:?} at {:?}", started.elapsed());
            match body {
                ToDevice::ConversationDeleted { conversation } => {
                    assert_eq!(conversation.as_str(), "c-live-delete");
                    deleted += 1;
                    assert_eq!(deleted, 1, "duplicate canonical deletion");
                }
                ToDevice::Ack { of } => {
                    assert_eq!(of.as_str(), "delete-live", "uncorrelated receipt");
                    assert_eq!(deleted, 1, "only the canonical broadcast precedes the ack");
                    acked = true;
                    break;
                }
                ToDevice::Error(error) => panic!("deletion error: {error:?}"),
                _ => {}
            }
        }
        if !keep_alive {
            assert!(ended, "idle control did not observe a raw connection end");
            assert!(!acked);
            assert_eq!(deleted, 0);
            assert!(eventually(|| store.log_lines(100).unwrap().iter().any(
                |l| l.event == "disconnected" && l.reason.as_deref() == Some(SILENT)
            )));
            for line in store
                .log_lines(100)
                .unwrap()
                .iter()
                .filter(|l| l.event == "disconnected")
            {
                eprintln!(
                    "pending-delete persisted reason={:?} at {:?}",
                    line.reason,
                    started.elapsed()
                );
            }
            // Allow native confirmation to finish before releasing the owned
            // plugin. This measures completion even after the origin went silent.
            assert!(eventually(|| store
                .conversation_info("c-live-delete")
                .unwrap()
                .is_none()));
            eprintln!(
                "pending-delete idle store completion at {:?}",
                started.elapsed()
            );
            owned.done.send(()).unwrap();
            assert_eq!(
                owned
                    .error
                    .take()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(6))
                    .unwrap(),
                Ok(())
            );
            return;
        }
        assert!(
            !ended,
            "live completion ended before receipt; inspect raw error above"
        );
        assert!(acked, "live completion deadline elapsed");
        assert!(store.conversation_info("c-live-delete").unwrap().is_none());
        device.send(
            "sync-after-delete",
            FromDevice::Sync {
                since: 0,
                open_items: false,
            },
        );
        let mut synced = false;
        while Instant::now() < deadline {
            if last_ping.elapsed() >= Duration::from_millis(160) {
                device.socket.send(Message::Ping(vec![2].into())).unwrap();
                last_ping = Instant::now();
            }
            let body = match device.socket.read() {
                Ok(Message::Binary(bytes)) => {
                    let plain = device.session.decrypt(&bytes).unwrap();
                    decode_to_device(&plain).unwrap().body
                }
                Ok(Message::Close(frame)) => panic!("final sync raw Close: {frame:?}"),
                Ok(_) => continue,
                Err(tungstenite::Error::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(e) => panic!("final sync raw error: {e:?}"),
            };
            match body {
                ToDevice::Synced { .. } => {
                    synced = true;
                    break;
                }
                // Sync replays the owner's deletion tombstones.
                ToDevice::ConversationDeleted { conversation } => {
                    assert_eq!(conversation.as_str(), "c-live-delete");
                }
                ToDevice::Ack { of } => panic!("unexpected extra receipt: {of:?}"),
                ToDevice::Error(error) => panic!("final sync error: {error:?}"),
                _ => {}
            }
        }
        assert!(synced, "final sync deadline elapsed");
        eprintln!("pending-delete final Sync at {:?}", started.elapsed());
        owned.done.send(()).unwrap();
        assert_eq!(
            owned
                .error
                .take()
                .unwrap()
                .recv_timeout(Duration::from_secs(6))
                .unwrap(),
            Ok(())
        );
    }

    /// The `conversation.deleted` of a forget reach the device that asked
    /// before its `ack` (ADR 0067), and again at its next sync.
    #[test]
    fn a_forget_tells_the_asking_device_of_each_deletion_before_its_ack() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        // A state database with no record of sandbox `gone`, and no folder
        // of it: its agents are confirmed removed.
        let layout = crate::layout::Layout::at(folder.path().join("enclos"));
        std::fs::create_dir_all(layout.data()).unwrap();
        let state = crate::state::sqlite::SqliteStateStore::new(
            layout.state_db(),
            layout.state_lock(),
            crate::state::Wait::Command,
        );
        {
            use crate::state::StateStore;
            let lock = state.lock().unwrap();
            state.migrate(&lock).unwrap();
        }
        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect(&bridge, &phone);
        let store = Store::open(&bridge.store).unwrap();
        assert_eq!(store.host_person().unwrap().as_deref(), Some(PERSON));
        store.ensure_home("gone/coder", PERSON, true).unwrap();
        store
            .conversation("c-gone", "gone", "coder", PERSON)
            .unwrap();
        let answer = |device: &mut PhoneLink, of: &str| loop {
            match device.receive() {
                Some(ToDevice::AgentsRemovedList { agents }) => break Ok(agents),
                Some(ToDevice::Error(e)) if e.of.as_ref().is_some_and(|o| o.as_str() == of) => {
                    break Err(e.code);
                }
                Some(_) => {}
                None => panic!("no answer to {of}"),
            }
        };
        device.send("removed-1", FromDevice::AgentsRemoved);
        // `lab/main` too: this bridge serves it, but no sandbox `lab` exists.
        let gone = "gone/coder".to_owned();
        assert!(answer(&mut device, "removed-1").unwrap().contains(&gone));
        // Not an agent's name: refused, answering the request.
        device.send(
            "forget-bad",
            FromDevice::AgentForget {
                agent: "Gone/coder".into(),
            },
        );
        assert_eq!(
            answer(&mut device, "forget-bad"),
            Err(ErrorCode::BadMessage)
        );
        device.send(
            "forget-1",
            FromDevice::AgentForget {
                agent: "gone/coder".into(),
            },
        );
        let mut deleted = Vec::new();
        loop {
            match device.receive() {
                Some(ToDevice::ConversationDeleted { conversation }) => {
                    deleted.push(conversation.to_string())
                }
                Some(ToDevice::Ack { of }) if of.as_str() == "forget-1" => break,
                Some(ToDevice::Error(e)) => panic!("forget refused: {}", e.message),
                Some(_) => {}
                None => panic!("no ack to the forget"),
            }
        }
        assert_eq!(deleted, ["c-gone", "home.gone.coder"]);
        // A device that was away hears of them at sync.
        device.send(
            "sync-after-forget",
            FromDevice::Sync {
                since: 0,
                open_items: false,
            },
        );
        let mut synced = Vec::new();
        loop {
            match device.receive() {
                Some(ToDevice::ConversationDeleted { conversation }) => {
                    synced.push(conversation.to_string())
                }
                Some(ToDevice::Synced { .. }) => break,
                Some(_) => {}
                None => panic!("no sync after the forget"),
            }
        }
        assert!(synced.contains(&"c-gone".to_owned()), "{synced:?}");
        assert!(synced.contains(&"home.gone.coder".to_owned()), "{synced:?}");
        device.send("removed-2", FromDevice::AgentsRemoved);
        assert!(!answer(&mut device, "removed-2").unwrap().contains(&gone));
    }

    fn collect_until_synced(device: &mut PhoneLink) -> Vec<ToDevice> {
        let mut frames = Vec::new();
        loop {
            match device.receive() {
                Some(frame @ ToDevice::Synced { .. }) => {
                    frames.push(frame);
                    return frames;
                }
                Some(frame) => frames.push(frame),
                None => panic!("connection closed before synced; got {frames:?}"),
            }
        }
    }

    fn held_task_fixture(id: &str, title: &str) -> enclos_protocol::held_task::HeldTask {
        enclos_protocol::held_task::HeldTask {
            task: enclos_protocol::HeldTaskId::new(id).unwrap(),
            title: title.into(),
            assignee: None,
            reason: "Waiting for decision".into(),
            last_error: None,
            since: 1_700_000_000,
            revision: enclos_protocol::HeldTaskRevision::new("e:1").unwrap(),
            resume: "Resume".into(),
            resumable: true,
            waits_on: enclos_protocol::held_task::WaitsOn::Person,
            decision_owner: None,
            episode: None,
            ask: None,
        }
    }

    fn held_sync_reporter(
        bridge: &Bridge,
        capabilities: Vec<Capability>,
    ) -> (BufReader<UnixStream>, UnixStream) {
        let (connected, connection) = std::sync::mpsc::channel();
        plugin_with_capabilities(&bridge.socket, capabilities, move |reader, writer| {
            connected.send((reader, writer)).unwrap();
        });
        bridge.hub.plugin("lab/main").unwrap();
        let (reader, writer) = connection.recv_timeout(Duration::from_secs(5)).unwrap();
        reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        (reader, writer)
    }

    fn report_held_sync_tasks(writer: &mut UnixStream, id: &str, report: FromPlugin) {
        writer
            .write_all(&encode_line(&Envelope::new(
                MessageId::new(id).unwrap(),
                report,
            )))
            .unwrap();
    }

    fn expect_held_sync_report_ack(reader: &mut BufReader<UnixStream>, id: &str) {
        let mut line = Vec::new();
        assert!(reader.read_until(b'\n', &mut line).unwrap() > 0);
        let frame = decode_from_bridge(&line).unwrap();
        assert!(
            matches!(&frame.body, FromBridge::Ack { of } if of.as_str() == id),
            "{frame:?}"
        );
    }

    fn request_held_sync(device: &mut PhoneLink, since: i64) {
        device.send(
            "sync",
            FromDevice::Sync {
                since,
                open_items: false,
            },
        );
    }

    #[test]
    fn held_attachment_submission_and_chunk_authority() {
        use enclos_protocol::held_task::{
            DecisionOwner, FILES_UNAVAILABLE, HeldTaskAsk, HeldTaskAttachmentSnapshot,
            HeldTaskFile, HoldEpisode, HoldSnapshot,
        };
        use enclos_protocol::plugin::ErrorCode;

        let folder = tempfile::tempdir().unwrap();
        let inbox = folder.path().join(".enclos-app/media");
        std::fs::create_dir_all(&inbox).unwrap();
        let bridge = bridge(inbox.parent().unwrap());
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let (mut reports, mut writer) = held_sync_reporter(
            &bridge,
            vec![
                Capability::HeldTasks,
                Capability::HeldTaskDecisions,
                Capability::HoldEpisodes,
                Capability::HeldTaskAttachmentsV1,
            ],
        );
        let mut task = held_task_fixture("t_files", "Review files");
        task.decision_owner = Some(DecisionOwner::Person);
        task.episode = Some(Ok(HoldEpisode {
            id: task.revision.clone(),
            started_at: now(),
            reminder_eligible: false,
        }));
        let snapshot = |revision, tasks| HoldSnapshot {
            revision,
            observed_at: now(),
            truncated: false,
            tasks,
        };
        report_held_sync_tasks(
            &mut writer,
            "base",
            FromPlugin::HeldTaskSnapshot(snapshot(1, vec![task.clone()])),
        );
        expect_held_sync_report_ack(&mut reports, "base");

        let task_with_ask = |asked| {
            let mut task = task.clone();
            task.ask = Some(HeldTaskAsk {
                decision: "Which option?".into(),
                blocked: "é".repeat(900),
                choices: vec!["First".into(), "Second".into()],
                recommended: None,
                settled: false,
                asked: Some(asked),
                attachments: vec![],
            });
            task
        };
        let submit = |writer: &mut UnixStream, id, base_revision, revision, files| {
            report_held_sync_tasks(
                writer,
                id,
                FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                    base_revision,
                    task: task.task.clone(),
                    files,
                    snapshot: snapshot(revision, vec![task_with_ask(revision as i64)]),
                }),
            );
        };
        let ready = |name: &str| {
            HeldTaskFile::Ready(OutAttachment {
                file: name.into(),
                mime: "text/plain".into(),
                name: format!("/private/staged/{name}"),
                size: 0,
            })
        };
        let names = ["third.txt", "first.txt", "fourth.txt", "second.txt"];
        for name in names {
            std::fs::write(inbox.join(name), name.repeat(ATTACHMENT_CHUNK)).unwrap();
        }
        let current = || {
            store
                .held_task("lab/main", task.task.as_str())
                .unwrap()
                .unwrap()
                .info
        };
        let files = || current().ask.unwrap().attachments;
        let mut before = vec![];
        for count in 0..=4 {
            let revision = count as u64 + 2;
            submit(
                &mut writer,
                "ordered",
                revision - 1,
                revision,
                names[..count].iter().map(|name| ready(name)).collect(),
            );
            expect_held_sync_report_ack(&mut reports, "ordered");
            let attachments = files();
            assert_eq!(
                attachments
                    .iter()
                    .map(|a| a.name.as_str())
                    .collect::<Vec<_>>(),
                names[..count]
            );
            assert!(attachments.iter().all(|a| !before.contains(&a.id)));
            before = attachments.into_iter().map(|a| a.id).collect();
        }
        let report = task_with_ask(6);
        report_held_sync_tasks(
            &mut writer,
            "repeat",
            FromPlugin::HeldTaskSnapshot(snapshot(7, vec![report])),
        );
        expect_held_sync_report_ack(&mut reports, "repeat");
        let prior = current();
        assert_eq!(
            files().iter().map(|a| a.id.clone()).collect::<Vec<_>>(),
            before
        );

        let held_dir = held_attachments::directory(&bridge.hub);
        std::fs::File::create(inbox.join("large"))
            .unwrap()
            .set_len(MAX_ATTACHMENT_BYTES + 1)
            .unwrap();
        std::os::unix::fs::symlink("/private/missing", inbox.join("link")).unwrap();
        for (request, staged, base, expected) in [
            ("count", vec![ready(names[0]); 5], 7, ErrorCode::BadMessage),
            (
                "producer",
                vec![ready(names[0]), HeldTaskFile::Unavailable],
                7,
                ErrorCode::BadMessage,
            ),
            (
                "missing",
                vec![ready(names[0]), ready("missing")],
                7,
                ErrorCode::BadMessage,
            ),
            (
                "large",
                vec![ready(names[0]), ready("large")],
                7,
                ErrorCode::BadMessage,
            ),
            (
                "link",
                vec![ready(names[0]), ready("link")],
                7,
                ErrorCode::BadMessage,
            ),
            ("stale", vec![ready(names[0])], 6, ErrorCode::Conflict),
        ] {
            submit(&mut writer, request, base, 8, staged);
            let mut line = Vec::new();
            reports.read_until(b'\n', &mut line).unwrap();
            let FromBridge::Error(error) = decode_from_bridge(&line).unwrap().body else {
                panic!("expected correlated refusal for {request}");
            };
            assert_eq!(error.of.as_ref().unwrap().as_str(), request);
            assert_eq!(error.code, expected);
            if matches!(request, "producer" | "missing" | "large" | "link") {
                assert!(error.message.starts_with("File 2:"), "{error:?}");
            }
            assert!(!error.message.contains("/private"));
            assert_eq!(current(), prior);
        }
        assert_eq!(std::fs::read_dir(&held_dir).unwrap().count(), 4);
        let saved = held_dir.with_extension("saved");
        std::fs::rename(&held_dir, &saved).unwrap();
        std::fs::write(&held_dir, "storage obstruction").unwrap();
        for (request, staged, expected_prefix) in [
            ("disk", vec![ready(names[0])], "File 1:"),
            (
                "disk-multi",
                vec![ready(names[0]), ready(names[1])],
                "Files 1-2:",
            ),
        ] {
            submit(&mut writer, request, 7, 8, staged);
            let mut line = Vec::new();
            reports.read_until(b'\n', &mut line).unwrap();
            let FromBridge::Error(error) = decode_from_bridge(&line).unwrap().body else {
                panic!("expected correlated refusal for {request}");
            };
            assert_eq!(error.of.as_ref().unwrap().as_str(), request);
            assert_eq!(error.code, ErrorCode::Internal);
            assert!(
                error.message.starts_with(expected_prefix),
                "expected affected file prefix {expected_prefix:?}, got {error:?}"
            );
            assert!(
                error.message.contains("shared held file storage failed"),
                "expected shared storage attribution, got {error:?}"
            );
            assert!(!error.message.contains("/private"));
            assert_eq!(current(), prior);
        }
        std::fs::remove_file(&held_dir).unwrap();
        std::fs::rename(saved, &held_dir).unwrap();

        let phone = paired(&bridge, "n-pixel");
        let (mut capable, auth) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![Capability::HeldTaskAttachmentsV1],
        );
        assert!(
            matches!(auth, Some(ToDevice::Authenticated { capabilities, .. })
            if capabilities.iter().any(|c| c == enclos_protocol::device::HELD_TASK_ATTACHMENTS_V1))
        );
        let (mut legacy, _) = connect_with(
            &bridge,
            &paired(&bridge, "n-pixel"),
            PERSON,
            vec![Capability::HeldTasksSyncV1],
        );
        request_held_sync(&mut legacy, 0);
        let frames = collect_until_synced(&mut legacy);
        assert!(frames.iter().any(
            |frame| matches!(frame, ToDevice::HeldTasksSyncItem { held_task, .. }
            if held_task.ask.as_ref().is_some_and(|ask| ask.attachments.is_empty()
                && ask.blocked.lines().next() == Some(FILES_UNAVAILABLE) && ask.choices.len() == 2))
        ));
        let id = &before[0];
        let fetch = |phone: &mut PhoneLink, offset| {
            phone.send(
                "fetch",
                FromDevice::AttachmentGet {
                    attachment: id.clone(),
                    offset,
                },
            );
            loop {
                match phone.receive() {
                    Some(frame @ ToDevice::AttachmentData { .. }) => break Some(frame),
                    Some(frame @ ToDevice::Error(_)) => break Some(frame),
                    Some(_) => (),
                    None => break None,
                }
            }
        };
        assert!(
            matches!(fetch(&mut capable, 0), Some(ToDevice::AttachmentData { attachment, offset: 0, .. }) if &attachment == id)
        );
        assert!(matches!(fetch(&mut legacy, 0), Some(ToDevice::Error(_))));
        let guest_login = "guest@example.com";
        *bridge.whois_login.lock().unwrap() = guest_login.into();
        let (mut guest, guest_auth) = connect_with(
            &bridge,
            &paired_as(&bridge, "n-pixel", guest_login),
            guest_login,
            vec![Capability::HeldTaskAttachmentsV1],
        );
        assert!(
            matches!(guest_auth, Some(ToDevice::Authenticated { capabilities, .. })
            if !capabilities.iter().any(|c| c == enclos_protocol::device::HELD_TASK_ATTACHMENTS_V1))
        );
        assert!(matches!(fetch(&mut guest, 0), Some(ToDevice::Error(_))));
        *bridge.whois_login.lock().unwrap() = PERSON.into();
        let paired_device = store
            .devices()
            .unwrap()
            .into_iter()
            .find(|d| d.id == phone.id)
            .unwrap();
        assert_eq!(
            store
                .held_attachment_size(id, &paired_device, "foreign@example.com")
                .unwrap(),
            None
        );
        let mut unpaired = paired_device.clone();
        unpaired.id = "unpaired".into();
        assert_eq!(
            store.held_attachment_size(id, &unpaired, PERSON).unwrap(),
            None
        );
        store.remove_device(&phone.id).unwrap();
        assert_eq!(
            store
                .held_attachment_size(id, &paired_device, PERSON)
                .unwrap(),
            None
        );
        assert!(!matches!(
            fetch(&mut capable, ATTACHMENT_CHUNK as u64),
            Some(ToDevice::AttachmentData { .. })
        ));

        // Even a message row and an ordinary file with the same ID cannot
        // redirect the shared endpoint after the held ask replaces it.
        let notice = store
            .held_notice_seq("home.lab.main", task.task.as_str())
            .unwrap()
            .unwrap();
        let message: String = store
            .db
            .query_row("SELECT id FROM messages WHERE seq=?1", [notice], |row| {
                row.get(0)
            })
            .unwrap();
        store
            .add_attachment(
                &StoredAttachment {
                    id: id.clone(),
                    conversation: "home.lab.main".into(),
                    mime: "text/plain".into(),
                    name: "ordinary.txt".into(),
                    size: 8,
                },
                &message,
            )
            .unwrap();
        std::fs::write(bridge.hub.media().join(id), b"ordinary").unwrap();
        submit(&mut writer, "empty", 7, 8, vec![]);
        expect_held_sync_report_ack(&mut reports, "empty");
        assert!(files().is_empty());
        assert_eq!(std::fs::read_dir(&held_dir).unwrap().count(), 0);
        let (mut fresh, _) = connect_with(
            &bridge,
            &paired(&bridge, "n-pixel"),
            PERSON,
            vec![Capability::HeldTaskAttachmentsV1],
        );
        assert!(matches!(
            fetch(&mut fresh, ATTACHMENT_CHUNK as u64),
            Some(ToDevice::Error(_))
        ));

        submit(&mut writer, "again", 8, 9, vec![ready(names[0])]);
        expect_held_sync_report_ack(&mut reports, "again");
        let answered_id = files()[0].id.clone();
        store
            .answer_held_task("lab/main", task.task.as_str(), current().revision, "First")
            .unwrap()
            .unwrap();
        report_held_sync_tasks(
            &mut writer,
            "repeat-after-answer",
            FromPlugin::HeldTaskSnapshot(snapshot(10, vec![task_with_ask(9)])),
        );
        expect_held_sync_report_ack(&mut reports, "repeat-after-answer");
        assert_eq!(
            current().state,
            enclos_protocol::held_task::HeldTaskState::Answered
        );
        assert!(files().is_empty());

        submit(&mut writer, "reask", 10, 11, vec![ready(names[0])]);
        expect_held_sync_report_ack(&mut reports, "reask");
        let settled_id = files()[0].id.clone();
        let mut settled = task_with_ask(11);
        settled.ask.as_mut().unwrap().settled = true;
        report_held_sync_tasks(
            &mut writer,
            "settled",
            FromPlugin::HeldTaskSnapshot(snapshot(12, vec![settled])),
        );
        expect_held_sync_report_ack(&mut reports, "settled");
        let phone = store
            .devices()
            .unwrap()
            .into_iter()
            .find(|d| d.person == PERSON && d.id != paired_device.id)
            .unwrap();
        assert_eq!(
            store
                .held_attachment_size(&answered_id, &phone, PERSON)
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .held_attachment_size(&settled_id, &phone, PERSON)
                .unwrap(),
            None
        );
        let mut next_hold = task.clone();
        next_hold.episode.as_mut().unwrap().as_mut().unwrap().id =
            enclos_protocol::HeldTaskRevision::new("new-episode").unwrap();
        report_held_sync_tasks(
            &mut writer,
            "new-hold",
            FromPlugin::HeldTaskSnapshot(snapshot(13, vec![next_hold])),
        );
        expect_held_sync_report_ack(&mut reports, "new-hold");
        let replacement_hold = current();
        submit(&mut writer, "old-episode", 13, 14, vec![ready(names[0])]);
        let mut line = Vec::new();
        reports.read_until(b'\n', &mut line).unwrap();
        assert!(
            matches!(decode_from_bridge(&line).unwrap().body, FromBridge::Error(error)
            if error.of.as_ref().is_some_and(|id| id.as_str() == "old-episode")
                && error.code == ErrorCode::Conflict)
        );
        assert_eq!(current(), replacement_hold);
    }

    #[test]
    fn held_attachment_replay_after_commit_preserves_the_answer() {
        check_held_attachment_replay(true);
    }

    #[test]
    fn held_attachment_replay_before_commit_refuses_and_preserves_the_prior_answer() {
        check_held_attachment_replay(false);
    }

    fn check_held_attachment_replay(committed: bool) {
        use enclos_protocol::held_task::{
            DecisionOwner, HeldTaskAsk, HeldTaskAttachmentSnapshot, HeldTaskFile, HoldEpisode,
            HoldSnapshot,
        };

        let folder = tempfile::tempdir().unwrap();
        let home = folder.path().join(".enclos-app");
        let inbox = home.join("media");
        std::fs::create_dir_all(&inbox).unwrap();
        std::fs::write(inbox.join("draft.txt"), "Draft").unwrap();
        let bridge = bridge(&home);
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let (connected, connection) = std::sync::mpsc::channel();
        plugin_with_capabilities(
            &bridge.socket,
            vec![
                Capability::HeldTasks,
                Capability::HeldTaskDecisions,
                Capability::HoldEpisodes,
                Capability::HeldTaskAttachmentsV1,
            ],
            move |reader, writer| connected.send((reader, writer)).unwrap(),
        );
        let receive = || {
            let (reader, writer) = connection.recv_timeout(Duration::from_secs(5)).unwrap();
            reader
                .get_ref()
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            (reader, writer)
        };
        bridge.hub.plugin("lab/main").unwrap();
        let (mut reports, mut writer) = receive();
        let mut task = held_task_fixture("t_replay", "Review draft");
        task.decision_owner = Some(DecisionOwner::Person);
        task.episode = Some(Ok(HoldEpisode {
            id: task.revision.clone(),
            started_at: now(),
            reminder_eligible: false,
        }));
        task.ask = Some(HeldTaskAsk {
            decision: "Keep the first draft?".into(),
            blocked: String::new(),
            choices: vec!["Keep".into(), "Revise".into()],
            recommended: None,
            settled: false,
            asked: Some(1),
            attachments: vec![],
        });
        let snapshot = |revision, tasks| HoldSnapshot {
            revision,
            observed_at: now(),
            truncated: false,
            tasks,
        };
        report_held_sync_tasks(
            &mut writer,
            "base",
            FromPlugin::HeldTaskSnapshot(snapshot(1, vec![task.clone()])),
        );
        expect_held_sync_report_ack(&mut reports, "base");
        let mut replacement = task.clone();
        let ask = replacement.ask.as_mut().unwrap();
        ask.asked = Some(2);
        ask.decision = "Use the revised draft?".into();
        let submission = HeldTaskAttachmentSnapshot {
            base_revision: 1,
            task: task.task.clone(),
            files: vec![HeldTaskFile::Ready(OutAttachment {
                file: "draft.txt".into(),
                mime: "text/plain".into(),
                name: "draft.txt".into(),
                size: 5,
            })],
            snapshot: snapshot(2, vec![replacement]),
        };
        let report = |writer: &mut UnixStream| {
            report_held_sync_tasks(
                writer,
                "same-request",
                FromPlugin::HeldTaskAttachments(submission.clone()),
            );
        };
        let current = || {
            store
                .held_task("lab/main", task.task.as_str())
                .unwrap()
                .unwrap()
        };
        if committed {
            report(&mut writer);
            expect_held_sync_report_ack(&mut reports, "same-request");
        }
        store
            .answer_held_task(
                "lab/main",
                task.task.as_str(),
                current().info.revision,
                "Keep",
            )
            .unwrap()
            .unwrap();
        let before = current();
        let stored = || store.held_report("lab/main", task.task.as_str()).unwrap();
        let before_body = serde_json::to_value(stored()).unwrap();
        assert_eq!(
            stored().ask.unwrap().attachments.len(),
            usize::from(committed)
        );
        writer.shutdown(std::net::Shutdown::Both).unwrap();
        let (mut reports, mut writer) = receive();
        // A replay must settle without copying, even if the staged source is gone.
        std::fs::remove_file(inbox.join("draft.txt")).unwrap();
        report(&mut writer);
        if committed {
            expect_held_sync_report_ack(&mut reports, "same-request");
        } else {
            let mut line = Vec::new();
            reports.read_until(b'\n', &mut line).unwrap();
            assert!(matches!(
                decode_from_bridge(&line).unwrap().body,
                FromBridge::Error(error)
                    if error.of.as_ref().is_some_and(|id| id.as_str() == "same-request")
                        && error.code == ErrorCode::Conflict
            ));
        }
        assert_eq!(current(), before);
        assert_eq!(serde_json::to_value(stored()).unwrap(), before_body);
    }

    #[test]
    fn held_attachment_bounded_copy_removes_failed_output() {
        struct ReadFailure(bool);
        impl std::io::Read for ReadFailure {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::replace(&mut self.0, true) {
                    return Err(std::io::Error::other("synthetic read failure"));
                }
                buf[0] = 9;
                Ok(1)
            }
        }
        let folder = tempfile::tempdir().unwrap();
        let output = folder.path().join("copy");
        assert!(
            matches!(copy_at_most(ReadFailure(false), &output, 8), Err(NotTaken::Refused(why))
            if why.contains("synthetic read failure"))
        );
        assert!(!output.exists());
        assert!(matches!(
            copy_at_most(&[0; 9][..], &output, 8),
            Err(NotTaken::Refused(_))
        ));
        assert!(!output.exists());
        assert!(matches!(
            copy_at_most(&[0][..], &output.join("missing-parent"), 8),
            Err(NotTaken::Failed(_))
        ));

        let dir = rustix::fs::open(
            folder.path(),
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        struct ObstructCleanup(std::os::fd::OwnedFd);
        impl std::io::Read for ObstructCleanup {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                rustix::fs::unlinkat(&self.0, "copy", rustix::fs::AtFlags::empty())?;
                rustix::fs::mkdirat(&self.0, "copy", rustix::fs::Mode::RWXU)?;
                Err(std::io::Error::other("synthetic read failure"))
            }
        }
        assert!(matches!(copy_at_most(ObstructCleanup(dir), &output, 8),
            Err(NotTaken::Failed(why)) if why.contains("partial file cleanup failed")));
    }

    #[test]
    fn held_attachment_submission_read_failure_after_first_copy_discards_and_preserves_prior() {
        use enclos_protocol::held_task::{
            DecisionOwner, HeldTaskAsk, HeldTaskAttachmentSnapshot, HeldTaskFile, HoldEpisode,
            HoldSnapshot,
        };
        use enclos_protocol::plugin::ErrorCode;

        let folder = tempfile::tempdir().unwrap();
        let inbox = folder.path().join(".enclos-app/media");
        std::fs::create_dir_all(&inbox).unwrap();
        let bridge = bridge(inbox.parent().unwrap());
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let (mut reports, mut writer) = held_sync_reporter(
            &bridge,
            vec![
                Capability::HeldTasks,
                Capability::HeldTaskDecisions,
                Capability::HoldEpisodes,
                Capability::HeldTaskAttachmentsV1,
            ],
        );
        let mut task = held_task_fixture("t_read_fail", "Read failure");
        task.decision_owner = Some(DecisionOwner::Person);
        task.episode = Some(Ok(HoldEpisode {
            id: task.revision.clone(),
            started_at: now(),
            reminder_eligible: false,
        }));
        let snapshot = |revision, tasks| HoldSnapshot {
            revision,
            observed_at: now(),
            truncated: false,
            tasks,
        };
        report_held_sync_tasks(
            &mut writer,
            "base",
            FromPlugin::HeldTaskSnapshot(snapshot(1, vec![task.clone()])),
        );
        expect_held_sync_report_ack(&mut reports, "base");

        let task_with_ask = |asked, decision: &str| {
            let mut task = task.clone();
            task.ask = Some(HeldTaskAsk {
                decision: decision.into(),
                blocked: "Waiting on review".into(),
                choices: vec!["First".into(), "Second".into()],
                recommended: None,
                settled: false,
                asked: Some(asked),
                attachments: vec![],
            });
            task
        };
        let ready = |name: &str| {
            HeldTaskFile::Ready(OutAttachment {
                file: name.into(),
                mime: "text/plain".into(),
                name: format!("/private/staged/{name}"),
                size: 0,
            })
        };
        for name in ["prior.txt", "first.txt", "second.txt"] {
            std::fs::write(inbox.join(name), name.repeat(128)).unwrap();
        }
        report_held_sync_tasks(
            &mut writer,
            "prior",
            FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                base_revision: 1,
                task: task.task.clone(),
                files: vec![ready("prior.txt")],
                snapshot: snapshot(2, vec![task_with_ask(2, "Prior question?")]),
            }),
        );
        expect_held_sync_report_ack(&mut reports, "prior");
        let current = || {
            store
                .held_task("lab/main", task.task.as_str())
                .unwrap()
                .unwrap()
                .info
        };
        let held_dir = held_attachments::directory(&bridge.hub);
        let dir_entries = || -> std::collections::BTreeSet<String> {
            std::fs::read_dir(&held_dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        };
        let prior = current();
        let before_files = dir_entries();
        assert_eq!(before_files.len(), 1);

        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![
                Capability::HeldTasksSyncV1,
                Capability::HeldTaskAttachmentsV1,
            ],
        );
        request_held_sync(&mut device, 0);
        let initial_frames = collect_until_synced(&mut device);
        let synced_seq = initial_frames
            .iter()
            .find_map(|frame| match frame {
                ToDevice::Synced { seq } => Some(*seq),
                _ => None,
            })
            .expect("initial sync seq");

        let _hook = held_attachments::install_test_hook(
            &held_dir,
            held_attachments::TestHook::FailRead {
                target_index: 1,
                seen: 0,
            },
        );
        report_held_sync_tasks(
            &mut writer,
            "read-fail",
            FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                base_revision: 2,
                task: task.task.clone(),
                files: vec![ready("first.txt"), ready("second.txt")],
                snapshot: snapshot(3, vec![task_with_ask(3, "New question?")]),
            }),
        );
        let mut line = Vec::new();
        reports.read_until(b'\n', &mut line).unwrap();
        let FromBridge::Error(error) = decode_from_bridge(&line).unwrap().body else {
            panic!("expected correlated refusal for read-fail");
        };
        assert_eq!(error.of.as_ref().unwrap().as_str(), "read-fail");
        assert_eq!(error.code, ErrorCode::BadMessage);
        assert!(error.message.starts_with("File 2:"), "{error:?}");
        assert!(
            error.message.contains("staged file:"),
            "expected staged-input attribution for source read failure, got {error:?}"
        );
        assert!(
            !error.message.contains("shared held file storage failed"),
            "source read failure must not blame shared storage: {error:?}"
        );
        assert!(
            error.message.contains("synthetic read failure"),
            "{error:?}"
        );
        assert!(!error.message.contains("/private"));
        assert_eq!(current(), prior);
        assert_eq!(dir_entries(), before_files);

        request_held_sync(&mut device, synced_seq);
        let frames = collect_until_synced(&mut device);
        assert!(
            !frames
                .iter()
                .any(|frame| matches!(frame, ToDevice::HeldTask { .. } | ToDevice::Message(_))),
            "failed submission must not publish a held ask: {frames:?}"
        );
        assert!(
            frames
                .iter()
                .any(|frame| matches!(frame, ToDevice::Synced { seq } if *seq == synced_seq)),
            "failed submission must not advance sync seq: {frames:?}"
        );
        assert!(
            frames.iter().any(|frame| matches!(
                frame,
                ToDevice::HeldTasksSyncItem { held_task, .. } if held_task == &prior
            )),
            "sync must preserve prior held ask: {frames:?}"
        );
    }

    #[test]
    fn held_attachment_submission_write_failure_after_first_copy_discards_and_preserves_prior() {
        use enclos_protocol::held_task::{
            DecisionOwner, HeldTaskAsk, HeldTaskAttachmentSnapshot, HeldTaskFile, HoldEpisode,
            HoldSnapshot,
        };
        use enclos_protocol::plugin::ErrorCode;

        let folder = tempfile::tempdir().unwrap();
        let inbox = folder.path().join(".enclos-app/media");
        std::fs::create_dir_all(&inbox).unwrap();
        let bridge = bridge(inbox.parent().unwrap());
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let (mut reports, mut writer) = held_sync_reporter(
            &bridge,
            vec![
                Capability::HeldTasks,
                Capability::HeldTaskDecisions,
                Capability::HoldEpisodes,
                Capability::HeldTaskAttachmentsV1,
            ],
        );
        let mut task = held_task_fixture("t_write_fail", "Write failure");
        task.decision_owner = Some(DecisionOwner::Person);
        task.episode = Some(Ok(HoldEpisode {
            id: task.revision.clone(),
            started_at: now(),
            reminder_eligible: false,
        }));
        let snapshot = |revision, tasks| HoldSnapshot {
            revision,
            observed_at: now(),
            truncated: false,
            tasks,
        };
        report_held_sync_tasks(
            &mut writer,
            "base",
            FromPlugin::HeldTaskSnapshot(snapshot(1, vec![task.clone()])),
        );
        expect_held_sync_report_ack(&mut reports, "base");

        let task_with_ask = |asked, decision: &str| {
            let mut task = task.clone();
            task.ask = Some(HeldTaskAsk {
                decision: decision.into(),
                blocked: "Waiting on review".into(),
                choices: vec!["First".into(), "Second".into()],
                recommended: None,
                settled: false,
                asked: Some(asked),
                attachments: vec![],
            });
            task
        };
        let ready = |name: &str| {
            HeldTaskFile::Ready(OutAttachment {
                file: name.into(),
                mime: "text/plain".into(),
                name: format!("/private/staged/{name}"),
                size: 0,
            })
        };
        for name in ["prior.txt", "first.txt", "second.txt"] {
            std::fs::write(inbox.join(name), name.repeat(128)).unwrap();
        }
        report_held_sync_tasks(
            &mut writer,
            "prior",
            FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                base_revision: 1,
                task: task.task.clone(),
                files: vec![ready("prior.txt")],
                snapshot: snapshot(2, vec![task_with_ask(2, "Prior question?")]),
            }),
        );
        expect_held_sync_report_ack(&mut reports, "prior");
        let current = || {
            store
                .held_task("lab/main", task.task.as_str())
                .unwrap()
                .unwrap()
                .info
        };
        let held_dir = held_attachments::directory(&bridge.hub);
        let dir_entries = || -> std::collections::BTreeSet<String> {
            std::fs::read_dir(&held_dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        };
        let prior = current();
        let before_files = dir_entries();
        assert_eq!(before_files.len(), 1);

        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![
                Capability::HeldTasksSyncV1,
                Capability::HeldTaskAttachmentsV1,
            ],
        );
        request_held_sync(&mut device, 0);
        let initial_frames = collect_until_synced(&mut device);
        let synced_seq = initial_frames
            .iter()
            .find_map(|frame| match frame {
                ToDevice::Synced { seq } => Some(*seq),
                _ => None,
            })
            .expect("initial sync seq");

        let _hook = held_attachments::install_test_hook(
            &held_dir,
            held_attachments::TestHook::FailWrite {
                target_index: 1,
                seen: 0,
            },
        );
        report_held_sync_tasks(
            &mut writer,
            "write-fail",
            FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                base_revision: 2,
                task: task.task.clone(),
                files: vec![ready("first.txt"), ready("second.txt")],
                snapshot: snapshot(3, vec![task_with_ask(3, "New question?")]),
            }),
        );
        let mut line = Vec::new();
        reports.read_until(b'\n', &mut line).unwrap();
        let FromBridge::Error(error) = decode_from_bridge(&line).unwrap().body else {
            panic!("expected correlated refusal for write-fail");
        };
        assert_eq!(error.of.as_ref().unwrap().as_str(), "write-fail");
        assert_eq!(error.code, ErrorCode::Internal);
        assert!(
            error.message.starts_with("Files 1-2:"),
            "expected affected file range for shared destination write failure, got {error:?}"
        );
        assert!(
            error.message.contains("shared held file storage failed"),
            "expected shared storage attribution for destination write failure, got {error:?}"
        );
        assert!(
            !error.message.contains("staged file"),
            "destination write failure must not blame staged input: {error:?}"
        );
        assert!(
            error.message.contains("synthetic write failure"),
            "{error:?}"
        );
        assert!(!error.message.contains("/private"));
        assert_eq!(current(), prior);
        assert_eq!(dir_entries(), before_files);
        drop(_hook);

        let _single_write_hook = held_attachments::install_test_hook(
            &held_dir,
            held_attachments::TestHook::FailWrite {
                target_index: 0,
                seen: 0,
            },
        );
        report_held_sync_tasks(
            &mut writer,
            "write-fail-single",
            FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                base_revision: 2,
                task: task.task.clone(),
                files: vec![ready("first.txt")],
                snapshot: snapshot(3, vec![task_with_ask(3, "New single question?")]),
            }),
        );
        let mut line = Vec::new();
        reports.read_until(b'\n', &mut line).unwrap();
        let FromBridge::Error(error) = decode_from_bridge(&line).unwrap().body else {
            panic!("expected correlated refusal for write-fail-single");
        };
        assert_eq!(error.of.as_ref().unwrap().as_str(), "write-fail-single");
        assert_eq!(error.code, ErrorCode::Internal);
        assert!(error.message.starts_with("File 1:"), "{error:?}");
        assert!(
            error.message.contains("shared held file storage failed"),
            "{error:?}"
        );
        assert!(!error.message.contains("staged file"), "{error:?}");
        assert!(
            error.message.contains("synthetic write failure"),
            "{error:?}"
        );
        assert!(!error.message.contains("/private"));
        assert_eq!(current(), prior);
        assert_eq!(dir_entries(), before_files);
        drop(_single_write_hook);

        let _create_hook = held_attachments::install_test_hook(
            &held_dir,
            held_attachments::TestHook::FailCreate {
                target_index: 1,
                seen: 0,
            },
        );
        report_held_sync_tasks(
            &mut writer,
            "create-fail",
            FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                base_revision: 2,
                task: task.task.clone(),
                files: vec![ready("first.txt"), ready("second.txt")],
                snapshot: snapshot(3, vec![task_with_ask(3, "New create question?")]),
            }),
        );
        let mut line = Vec::new();
        reports.read_until(b'\n', &mut line).unwrap();
        let FromBridge::Error(error) = decode_from_bridge(&line).unwrap().body else {
            panic!("expected correlated refusal for create-fail");
        };
        assert_eq!(error.of.as_ref().unwrap().as_str(), "create-fail");
        assert_eq!(error.code, ErrorCode::Internal);
        assert!(error.message.starts_with("Files 1-2:"), "{error:?}");
        assert!(
            error.message.contains("shared held file storage failed"),
            "{error:?}"
        );
        assert!(!error.message.contains("staged file"), "{error:?}");
        assert!(
            error.message.contains("synthetic create failure"),
            "{error:?}"
        );
        assert!(!error.message.contains("/private"));
        assert_eq!(current(), prior);
        assert_eq!(dir_entries(), before_files);
        drop(_create_hook);

        request_held_sync(&mut device, synced_seq);
        let frames = collect_until_synced(&mut device);
        assert!(
            !frames
                .iter()
                .any(|frame| matches!(frame, ToDevice::HeldTask { .. } | ToDevice::Message(_))),
            "failed submission must not publish a held ask: {frames:?}"
        );
        assert!(
            frames
                .iter()
                .any(|frame| matches!(frame, ToDevice::Synced { seq } if *seq == synced_seq)),
            "failed submission must not advance sync seq: {frames:?}"
        );
        assert!(
            frames.iter().any(|frame| matches!(
                frame,
                ToDevice::HeldTasksSyncItem { held_task, .. } if held_task == &prior
            )),
            "sync must preserve prior held ask: {frames:?}"
        );
    }

    #[test]
    fn held_attachment_submission_missing_dir_create_failure_reports_shared_storage() {
        use enclos_protocol::held_task::{
            DecisionOwner, HeldTaskAsk, HeldTaskAttachmentSnapshot, HeldTaskFile, HoldEpisode,
            HoldSnapshot,
        };
        use enclos_protocol::plugin::ErrorCode;

        let folder = tempfile::tempdir().unwrap();
        let inbox = folder.path().join(".enclos-app/media");
        std::fs::create_dir_all(&inbox).unwrap();
        let bridge = bridge(inbox.parent().unwrap());
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let (mut reports, mut writer) = held_sync_reporter(
            &bridge,
            vec![
                Capability::HeldTasks,
                Capability::HeldTaskDecisions,
                Capability::HoldEpisodes,
                Capability::HeldTaskAttachmentsV1,
            ],
        );
        let mut task = held_task_fixture("t_dir_fail", "Dir create failure");
        task.decision_owner = Some(DecisionOwner::Person);
        task.episode = Some(Ok(HoldEpisode {
            id: task.revision.clone(),
            started_at: now(),
            reminder_eligible: false,
        }));
        let snapshot = |revision, tasks| HoldSnapshot {
            revision,
            observed_at: now(),
            truncated: false,
            tasks,
        };
        let task_with_ask = |asked, decision: &str| {
            let mut task = task.clone();
            task.ask = Some(HeldTaskAsk {
                decision: decision.into(),
                blocked: "Waiting on review".into(),
                choices: vec!["First".into(), "Second".into()],
                recommended: None,
                settled: false,
                asked: Some(asked),
                attachments: vec![],
            });
            task
        };
        report_held_sync_tasks(
            &mut writer,
            "prior",
            FromPlugin::HeldTaskSnapshot(snapshot(1, vec![task_with_ask(1, "Prior question?")])),
        );
        expect_held_sync_report_ack(&mut reports, "prior");
        let current = || {
            store
                .held_task("lab/main", task.task.as_str())
                .unwrap()
                .unwrap()
                .info
        };
        let prior = current();
        let held_dir = held_attachments::directory(&bridge.hub);
        assert!(!held_dir.exists());

        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![
                Capability::HeldTasksSyncV1,
                Capability::HeldTaskAttachmentsV1,
            ],
        );
        request_held_sync(&mut device, 0);
        let initial_frames = collect_until_synced(&mut device);
        let synced_seq = initial_frames
            .iter()
            .find_map(|frame| match frame {
                ToDevice::Synced { seq } => Some(*seq),
                _ => None,
            })
            .expect("initial sync seq");

        let ready = |name: &str| {
            HeldTaskFile::Ready(OutAttachment {
                file: name.into(),
                mime: "text/plain".into(),
                name: format!("/private/staged/{name}"),
                size: 0,
            })
        };
        for name in ["first.txt", "second.txt"] {
            std::fs::write(inbox.join(name), name.repeat(128)).unwrap();
        }
        let _hook = held_attachments::install_test_hook(
            &held_dir,
            held_attachments::TestHook::FailDirCreate,
        );
        for (request, staged, expected_prefix) in [
            ("dir-create-single", vec![ready("first.txt")], "File 1:"),
            (
                "dir-create-multi",
                vec![ready("first.txt"), ready("second.txt")],
                "Files 1-2:",
            ),
        ] {
            report_held_sync_tasks(
                &mut writer,
                request,
                FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                    base_revision: 1,
                    task: task.task.clone(),
                    files: staged,
                    snapshot: snapshot(2, vec![task_with_ask(2, "New question?")]),
                }),
            );
            let mut line = Vec::new();
            reports.read_until(b'\n', &mut line).unwrap();
            let FromBridge::Error(error) = decode_from_bridge(&line).unwrap().body else {
                panic!("expected correlated refusal for {request}");
            };
            assert_eq!(error.of.as_ref().unwrap().as_str(), request);
            assert_eq!(error.code, ErrorCode::Internal);
            assert!(
                error.message.starts_with(expected_prefix),
                "expected affected file prefix {expected_prefix:?}, got {error:?}"
            );
            assert!(
                error.message.contains("shared held file storage failed"),
                "expected shared storage attribution, got {error:?}"
            );
            assert!(
                !error.message.contains("staged file"),
                "directory creation failure must not blame staged input: {error:?}"
            );
            assert!(
                error
                    .message
                    .contains("synthetic directory creation failure"),
                "{error:?}"
            );
            assert!(!error.message.contains("/private"));
            assert!(!held_dir.exists());
            assert_eq!(current(), prior);
        }

        request_held_sync(&mut device, synced_seq);
        let frames = collect_until_synced(&mut device);
        assert!(
            !frames
                .iter()
                .any(|frame| matches!(frame, ToDevice::HeldTask { .. } | ToDevice::Message(_))),
            "failed submission must not publish a held ask: {frames:?}"
        );
        assert!(
            frames
                .iter()
                .any(|frame| matches!(frame, ToDevice::Synced { seq } if *seq == synced_seq)),
            "failed submission must not advance sync seq: {frames:?}"
        );
        assert!(
            frames.iter().any(|frame| matches!(
                frame,
                ToDevice::HeldTasksSyncItem { held_task, .. } if held_task == &prior
            )),
            "sync must preserve prior held ask: {frames:?}"
        );
    }

    #[test]
    fn held_attachment_submission_hold_change_during_copy_discards_and_preserves_newer() {
        use enclos_protocol::held_task::{
            DecisionOwner, HeldTaskAsk, HeldTaskAttachmentSnapshot, HeldTaskFile, HoldEpisode,
            HoldSnapshot,
        };
        use enclos_protocol::plugin::ErrorCode;

        let folder = tempfile::tempdir().unwrap();
        let inbox = folder.path().join(".enclos-app/media");
        std::fs::create_dir_all(&inbox).unwrap();
        let bridge = bridge(inbox.parent().unwrap());
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let (mut reports, mut writer) = held_sync_reporter(
            &bridge,
            vec![
                Capability::HeldTasks,
                Capability::HeldTaskDecisions,
                Capability::HoldEpisodes,
                Capability::HeldTaskAttachmentsV1,
            ],
        );
        let mut task = held_task_fixture("t_mid_copy", "Hold change during copy");
        task.decision_owner = Some(DecisionOwner::Person);
        task.episode = Some(Ok(HoldEpisode {
            id: task.revision.clone(),
            started_at: now(),
            reminder_eligible: false,
        }));
        let snapshot = |revision, tasks| HoldSnapshot {
            revision,
            observed_at: now(),
            truncated: false,
            tasks,
        };
        report_held_sync_tasks(
            &mut writer,
            "base",
            FromPlugin::HeldTaskSnapshot(snapshot(1, vec![task.clone()])),
        );
        expect_held_sync_report_ack(&mut reports, "base");

        let task_with_ask = |asked, decision: &str| {
            let mut task = task.clone();
            task.ask = Some(HeldTaskAsk {
                decision: decision.into(),
                blocked: "Waiting on review".into(),
                choices: vec!["First".into(), "Second".into()],
                recommended: None,
                settled: false,
                asked: Some(asked),
                attachments: vec![],
            });
            task
        };
        let ready = |name: &str| {
            HeldTaskFile::Ready(OutAttachment {
                file: name.into(),
                mime: "text/plain".into(),
                name: format!("/private/staged/{name}"),
                size: 0,
            })
        };
        for name in ["prior.txt", "first.txt", "second.txt"] {
            std::fs::write(inbox.join(name), name.repeat(128)).unwrap();
        }
        report_held_sync_tasks(
            &mut writer,
            "prior",
            FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                base_revision: 1,
                task: task.task.clone(),
                files: vec![ready("prior.txt")],
                snapshot: snapshot(2, vec![task_with_ask(2, "Prior question?")]),
            }),
        );
        expect_held_sync_report_ack(&mut reports, "prior");
        let current = || {
            store
                .held_task("lab/main", task.task.as_str())
                .unwrap()
                .unwrap()
                .info
        };
        let held_dir = held_attachments::directory(&bridge.hub);
        let dir_entries = || -> std::collections::BTreeSet<String> {
            std::fs::read_dir(&held_dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        };
        let before_files = dir_entries();
        assert_eq!(before_files.len(), 1);

        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![
                Capability::HeldTasksSyncV1,
                Capability::HeldTaskAttachmentsV1,
            ],
        );
        request_held_sync(&mut device, 0);
        let initial_frames = collect_until_synced(&mut device);
        let synced_seq = initial_frames
            .iter()
            .find_map(|frame| match frame {
                ToDevice::Synced { seq } => Some(*seq),
                _ => None,
            })
            .expect("initial sync seq");

        let entered = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::new(std::sync::Barrier::new(2));
        let _hook = held_attachments::install_test_hook(
            &held_dir,
            held_attachments::TestHook::PauseAfterCopy {
                after_copies: 1,
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            },
        );
        report_held_sync_tasks(
            &mut writer,
            "hold-changed",
            FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                base_revision: 2,
                task: task.task.clone(),
                files: vec![ready("first.txt"), ready("second.txt")],
                snapshot: snapshot(3, vec![task_with_ask(3, "Stale question?")]),
            }),
        );
        // Wait deterministically until File 1 has been copied into held_dir.
        entered.wait();
        assert_eq!(dir_entries().len(), before_files.len() + 1);

        // Replace the hold while copying is paused mid-submission.
        let home = store.home_of("lab/main").unwrap().unwrap();
        let mut replacement = task.clone();
        replacement.title = "Replacement hold".into();
        replacement.revision = enclos_protocol::HeldTaskRevision::new("rev-during-copy").unwrap();
        replacement.episode.as_mut().unwrap().as_mut().unwrap().id =
            enclos_protocol::HeldTaskRevision::new("episode-during-copy").unwrap();
        store
            .project_held_report("lab/main", &home, &[replacement], false, None)
            .unwrap();
        let newer = current();
        assert_eq!(newer.title, "Replacement hold");

        release.wait();

        let mut line = Vec::new();
        reports.read_until(b'\n', &mut line).unwrap();
        let FromBridge::Error(error) = decode_from_bridge(&line).unwrap().body else {
            panic!("expected correlated refusal for hold-changed");
        };
        assert_eq!(error.of.as_ref().unwrap().as_str(), "hold-changed");
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(!error.message.contains("/private"));
        assert_eq!(current(), newer);
        assert_eq!(dir_entries(), before_files);

        request_held_sync(&mut device, synced_seq);
        let frames = collect_until_synced(&mut device);
        assert!(
            !frames
                .iter()
                .any(|frame| matches!(frame, ToDevice::HeldTask { .. } | ToDevice::Message(_))),
            "stale submission must not publish a held ask: {frames:?}"
        );
        assert!(
            frames
                .iter()
                .any(|frame| matches!(frame, ToDevice::Synced { seq } if *seq == synced_seq)),
            "stale submission must not advance sync seq: {frames:?}"
        );
        assert!(
            frames.iter().any(|frame| matches!(
                frame,
                ToDevice::HeldTasksSyncItem { held_task, .. } if held_task == &newer
            )),
            "sync must preserve newer hold state: {frames:?}"
        );
    }

    #[test]
    fn held_attachment_initial_handover_promotes_unreported_and_team_holds() {
        use enclos_protocol::held_task::{
            DecisionOwner, FILES_UNAVAILABLE, HeldTaskAsk, HeldTaskAttachmentSnapshot,
            HeldTaskFile, HeldTaskState, HoldEpisode, HoldSnapshot,
        };
        use enclos_protocol::plugin::ErrorCode;

        let folder = tempfile::tempdir().unwrap();
        let inbox = folder.path().join(".enclos-app/media");
        std::fs::create_dir_all(&inbox).unwrap();
        let bridge = bridge(inbox.parent().unwrap());
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let (mut reports, mut writer) = held_sync_reporter(
            &bridge,
            vec![
                Capability::HeldTasks,
                Capability::HeldTaskDecisions,
                Capability::HoldEpisodes,
                Capability::HeldTaskAttachmentsV1,
            ],
        );
        let snapshot = |revision, tasks| HoldSnapshot {
            revision,
            observed_at: now(),
            truncated: false,
            tasks,
        };
        let ready = |name: &str| {
            HeldTaskFile::Ready(OutAttachment {
                file: name.into(),
                mime: "text/plain".into(),
                name: format!("/private/staged/{name}"),
                size: 0,
            })
        };
        let names = ["third.txt", "first.txt", "second.txt"];
        for name in names {
            std::fs::write(inbox.join(name), name.repeat(ATTACHMENT_CHUNK)).unwrap();
        }
        let mk_ask = |asked, decision: &str| HeldTaskAsk {
            decision: decision.into(),
            blocked: "é".repeat(900),
            choices: vec!["Approve".into(), "Pause".into()],
            recommended: Some(0),
            settled: false,
            asked: Some(asked),
            attachments: vec![],
        };

        let phone = paired(&bridge, "n-pixel");
        let (mut capable, _) = connect_with(
            &bridge,
            &phone,
            PERSON,
            vec![
                Capability::HeldTasksSyncV1,
                Capability::HeldTaskAttachmentsV1,
            ],
        );
        let (mut legacy, _) = connect_with(
            &bridge,
            &paired(&bridge, "n-pixel"),
            PERSON,
            vec![Capability::HeldTasksSyncV1],
        );
        let guest_login = "guest@example.com";
        *bridge.whois_login.lock().unwrap() = guest_login.into();
        let (mut guest, _) = connect_with(
            &bridge,
            &paired_as(&bridge, "n-pixel", guest_login),
            guest_login,
            vec![Capability::HeldTaskAttachmentsV1],
        );
        *bridge.whois_login.lock().unwrap() = PERSON.into();

        let fetch = |link: &mut PhoneLink, id: &str| {
            link.send(
                "fetch",
                FromDevice::AttachmentGet {
                    attachment: id.to_owned(),
                    offset: 0,
                },
            );
            loop {
                match link.receive() {
                    Some(frame @ ToDevice::AttachmentData { .. }) => break Some(frame),
                    Some(frame @ ToDevice::Error(_)) => break Some(frame),
                    Some(_) => (),
                    None => break None,
                }
            }
        };

        // 1. Unreported hold (omitted from baseline snapshot, e.g. waiting on agent):
        //    promoted in one step with 3 ordered attachments.
        report_held_sync_tasks(
            &mut writer,
            "base-empty",
            FromPlugin::HeldTaskSnapshot(snapshot(1, vec![])),
        );
        expect_held_sync_report_ack(&mut reports, "base-empty");
        assert!(
            store
                .held_task("lab/main", "t_unreported")
                .unwrap()
                .is_none()
        );

        let mut unreported = held_task_fixture("t_unreported", "Unreported hold");
        unreported.decision_owner = Some(DecisionOwner::Person);
        unreported.episode = Some(Ok(HoldEpisode {
            id: unreported.revision.clone(),
            started_at: now(),
            reminder_eligible: false,
        }));
        unreported.ask = Some(mk_ask(10, "Ship unreported?"));
        report_held_sync_tasks(
            &mut writer,
            "promote-unreported",
            FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                base_revision: 1,
                task: unreported.task.clone(),
                files: names.iter().map(|n| ready(n)).collect(),
                snapshot: snapshot(2, vec![unreported.clone()]),
            }),
        );
        expect_held_sync_report_ack(&mut reports, "promote-unreported");

        let card = store
            .held_task("lab/main", "t_unreported")
            .unwrap()
            .unwrap();
        assert_eq!(card.info.state, HeldTaskState::Held);
        assert_eq!(card.decision_owner, Some(DecisionOwner::Person));
        let attachments = card.info.ask.as_ref().unwrap().attachments.clone();
        assert_eq!(
            attachments
                .iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>(),
            names
        );
        assert!(
            attachments
                .iter()
                .all(|a| a.id.starts_with(held_attachments::ID_PREFIX))
        );
        assert!(
            matches!(fetch(&mut capable, &attachments[0].id), Some(ToDevice::AttachmentData { attachment, offset: 0, .. }) if attachment == attachments[0].id)
        );
        assert!(matches!(
            fetch(&mut legacy, &attachments[0].id),
            Some(ToDevice::Error(_))
        ));
        assert!(matches!(
            fetch(&mut guest, &attachments[0].id),
            Some(ToDevice::Error(_))
        ));

        // Legacy device sees FILES_UNAVAILABLE warning and choices, with no attachment IDs.
        request_held_sync(&mut legacy, 0);
        let legacy_frames = collect_until_synced(&mut legacy);
        assert!(legacy_frames.iter().any(|frame| matches!(
            frame,
            ToDevice::HeldTasksSyncItem { held_task, .. }
                if held_task.task.as_str() == "t_unreported"
                    && held_task.ask.as_ref().is_some_and(|ask| {
                        ask.attachments.is_empty()
                            && ask.blocked.lines().next() == Some(FILES_UNAVAILABLE)
                            && ask.choices.len() == 2
                    })
        )));

        // Repeated ordinary snapshot preserves attachments on the promoted card.
        report_held_sync_tasks(
            &mut writer,
            "repeat-unreported",
            FromPlugin::HeldTaskSnapshot(snapshot(3, vec![unreported.clone()])),
        );
        expect_held_sync_report_ack(&mut reports, "repeat-unreported");
        assert_eq!(
            store
                .held_task("lab/main", "t_unreported")
                .unwrap()
                .unwrap()
                .info
                .ask
                .unwrap()
                .attachments,
            attachments
        );

        // 2. Team-owned hold: baseline lists it as Team (no ask), then promoted in one step.
        let mut team = held_task_fixture("t_team", "Team hold");
        team.decision_owner = Some(DecisionOwner::Team);
        team.episode = Some(Ok(HoldEpisode {
            id: team.revision.clone(),
            started_at: now(),
            reminder_eligible: false,
        }));
        report_held_sync_tasks(
            &mut writer,
            "base-team",
            FromPlugin::HeldTaskSnapshot(snapshot(4, vec![unreported.clone(), team.clone()])),
        );
        expect_held_sync_report_ack(&mut reports, "base-team");
        let team_before = store.held_task("lab/main", "t_team").unwrap().unwrap();
        assert_eq!(team_before.decision_owner, Some(DecisionOwner::Team));
        assert!(team_before.info.ask.is_none());

        let mut team_promoted = team.clone();
        team_promoted.decision_owner = Some(DecisionOwner::Person);
        team_promoted.ask = Some(mk_ask(20, "Ship team hold?"));
        report_held_sync_tasks(
            &mut writer,
            "promote-team",
            FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                base_revision: 4,
                task: team.task.clone(),
                files: vec![ready("first.txt"), ready("second.txt")],
                snapshot: snapshot(5, vec![unreported.clone(), team_promoted.clone()]),
            }),
        );
        expect_held_sync_report_ack(&mut reports, "promote-team");
        let team_card = store.held_task("lab/main", "t_team").unwrap().unwrap();
        assert_eq!(team_card.info.state, HeldTaskState::Held);
        assert_eq!(team_card.decision_owner, Some(DecisionOwner::Person));
        let team_attachments = team_card.info.ask.as_ref().unwrap().attachments.clone();
        assert_eq!(
            team_attachments
                .iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>(),
            ["first.txt", "second.txt"]
        );
        assert!(
            matches!(fetch(&mut capable, &team_attachments[0].id), Some(ToDevice::AttachmentData { attachment, offset: 0, .. }) if attachment == team_attachments[0].id)
        );
        assert!(matches!(
            fetch(&mut legacy, &team_attachments[0].id),
            Some(ToDevice::Error(_))
        ));

        // 3. Previously released hold can be promoted on a new hold with files;
        //    an active Unknown-owned hold is still refused.
        let mut unknown = held_task_fixture("t_unknown", "Unknown owner");
        unknown.decision_owner = Some(DecisionOwner::Unknown);
        unknown.episode = Some(Ok(HoldEpisode {
            id: unknown.revision.clone(),
            started_at: now(),
            reminder_eligible: false,
        }));
        report_held_sync_tasks(
            &mut writer,
            "release-and-unknown",
            FromPlugin::HeldTaskSnapshot(snapshot(6, vec![unknown.clone()])),
        );
        expect_held_sync_report_ack(&mut reports, "release-and-unknown");
        assert_eq!(
            store
                .held_task("lab/main", "t_unreported")
                .unwrap()
                .unwrap()
                .info
                .state,
            HeldTaskState::Released
        );

        // Unknown-owned card refuses attachment handover.
        let mut unknown_ask = unknown.clone();
        unknown_ask.decision_owner = Some(DecisionOwner::Person);
        unknown_ask.ask = Some(mk_ask(30, "Claim unknown?"));
        report_held_sync_tasks(
            &mut writer,
            "refuse-unknown",
            FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                base_revision: 6,
                task: unknown.task.clone(),
                files: vec![ready("first.txt")],
                snapshot: snapshot(7, vec![unknown_ask]),
            }),
        );
        let mut line = Vec::new();
        reports.read_until(b'\n', &mut line).unwrap();
        assert!(matches!(
            decode_from_bridge(&line).unwrap().body,
            FromBridge::Error(error)
                if error.of.as_ref().is_some_and(|id| id.as_str() == "refuse-unknown")
                    && error.code == ErrorCode::Conflict
        ));
        assert_eq!(
            store
                .held_task("lab/main", "t_unknown")
                .unwrap()
                .unwrap()
                .decision_owner,
            Some(DecisionOwner::Unknown)
        );

        // Previously released task re-held with a new episode promotes cleanly.
        let mut reheld = held_task_fixture("t_unreported", "Re-held task");
        reheld.revision = enclos_protocol::HeldTaskRevision::new("rev-new").unwrap();
        reheld.decision_owner = Some(DecisionOwner::Person);
        reheld.episode = Some(Ok(HoldEpisode {
            id: enclos_protocol::HeldTaskRevision::new("ep-new").unwrap(),
            started_at: now(),
            reminder_eligible: false,
        }));
        reheld.ask = Some(mk_ask(40, "Re-held with file?"));
        report_held_sync_tasks(
            &mut writer,
            "promote-reheld",
            FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                base_revision: 6,
                task: reheld.task.clone(),
                files: vec![ready("second.txt")],
                snapshot: snapshot(7, vec![unknown, reheld]),
            }),
        );
        expect_held_sync_report_ack(&mut reports, "promote-reheld");
        let reheld_card = store
            .held_task("lab/main", "t_unreported")
            .unwrap()
            .unwrap();
        assert_eq!(reheld_card.info.state, HeldTaskState::Held);
        assert_eq!(reheld_card.decision_owner, Some(DecisionOwner::Person));
        assert_eq!(reheld_card.info.ask.unwrap().attachments.len(), 1);
    }

    #[test]
    fn held_attachment_initial_handover_failures_leave_hold_unpromoted_and_clean() {
        use enclos_protocol::held_task::{
            DecisionOwner, HeldTaskAsk, HeldTaskAttachmentSnapshot, HeldTaskFile, HoldEpisode,
            HoldSnapshot,
        };
        use enclos_protocol::plugin::ErrorCode;

        let folder = tempfile::tempdir().unwrap();
        let inbox = folder.path().join(".enclos-app/media");
        std::fs::create_dir_all(&inbox).unwrap();
        let bridge = bridge(inbox.parent().unwrap());
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let (mut reports, mut writer) = held_sync_reporter(
            &bridge,
            vec![
                Capability::HeldTasks,
                Capability::HeldTaskDecisions,
                Capability::HoldEpisodes,
                Capability::HeldTaskAttachmentsV1,
            ],
        );
        let held_dir = held_attachments::directory(&bridge.hub);
        let held_count = || match std::fs::read_dir(&held_dir) {
            Ok(entries) => entries.count(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => panic!("read_dir failed: {e}"),
        };
        let snapshot = |revision, tasks| HoldSnapshot {
            revision,
            observed_at: now(),
            truncated: false,
            tasks,
        };
        let ready = |name: &str| {
            HeldTaskFile::Ready(OutAttachment {
                file: name.into(),
                mime: "text/plain".into(),
                name: format!("/private/staged/{name}"),
                size: 0,
            })
        };
        std::fs::write(inbox.join("good.txt"), "good").unwrap();
        std::fs::File::create(inbox.join("large"))
            .unwrap()
            .set_len(MAX_ATTACHMENT_BYTES + 1)
            .unwrap();
        std::os::unix::fs::symlink("/private/secret", inbox.join("link")).unwrap();
        std::fs::write(inbox.join("hard-target"), "linked").unwrap();
        std::fs::hard_link(inbox.join("hard-target"), inbox.join("hard")).unwrap();

        let mut team = held_task_fixture("t_team_fail", "Team failure test");
        team.decision_owner = Some(DecisionOwner::Team);
        team.episode = Some(Ok(HoldEpisode {
            id: team.revision.clone(),
            started_at: now(),
            reminder_eligible: false,
        }));
        report_held_sync_tasks(
            &mut writer,
            "base",
            FromPlugin::HeldTaskSnapshot(snapshot(1, vec![team.clone()])),
        );
        expect_held_sync_report_ack(&mut reports, "base");
        let team_before = store.held_task("lab/main", "t_team_fail").unwrap().unwrap();

        let mk_ask = |asked| HeldTaskAsk {
            decision: "Should fail?".into(),
            blocked: "Waiting".into(),
            choices: vec!["Yes".into()],
            recommended: None,
            settled: false,
            asked: Some(asked),
            attachments: vec![],
        };

        let mut unreported_cand = held_task_fixture("t_woken_fail", "Woken failure test");
        unreported_cand.decision_owner = Some(DecisionOwner::Person);
        unreported_cand.episode = Some(Ok(HoldEpisode {
            id: unreported_cand.revision.clone(),
            started_at: now(),
            reminder_eligible: false,
        }));
        unreported_cand.ask = Some(mk_ask(10));

        let mut team_cand = team.clone();
        team_cand.decision_owner = Some(DecisionOwner::Person);
        team_cand.ask = Some(mk_ask(11));

        for (label, target, tasks, files, base_rev, expected_code) in [
            (
                "woken-missing",
                unreported_cand.task.clone(),
                vec![team.clone(), unreported_cand.clone()],
                vec![ready("good.txt"), ready("missing")],
                1,
                ErrorCode::BadMessage,
            ),
            (
                "woken-large",
                unreported_cand.task.clone(),
                vec![team.clone(), unreported_cand.clone()],
                vec![ready("good.txt"), ready("large")],
                1,
                ErrorCode::BadMessage,
            ),
            (
                "woken-symlink",
                unreported_cand.task.clone(),
                vec![team.clone(), unreported_cand.clone()],
                vec![ready("good.txt"), ready("link")],
                1,
                ErrorCode::BadMessage,
            ),
            (
                "woken-hardlink",
                unreported_cand.task.clone(),
                vec![team.clone(), unreported_cand.clone()],
                vec![ready("good.txt"), ready("hard")],
                1,
                ErrorCode::BadMessage,
            ),
            (
                "woken-over-limit",
                unreported_cand.task.clone(),
                vec![team.clone(), unreported_cand.clone()],
                vec![ready("good.txt"); 5],
                1,
                ErrorCode::BadMessage,
            ),
            (
                "woken-stale-base",
                unreported_cand.task.clone(),
                vec![team.clone(), unreported_cand.clone()],
                vec![ready("good.txt")],
                99,
                ErrorCode::Conflict,
            ),
            (
                "team-missing",
                team_cand.task.clone(),
                vec![team_cand.clone()],
                vec![ready("good.txt"), ready("missing")],
                1,
                ErrorCode::BadMessage,
            ),
            (
                "team-unavailable",
                team_cand.task.clone(),
                vec![team_cand.clone()],
                vec![ready("good.txt"), HeldTaskFile::Unavailable],
                1,
                ErrorCode::BadMessage,
            ),
            (
                "team-stale-episode",
                team_cand.task.clone(),
                vec![{
                    let mut stale = team_cand.clone();
                    stale.episode.as_mut().unwrap().as_mut().unwrap().id =
                        enclos_protocol::HeldTaskRevision::new("stale-ep").unwrap();
                    stale
                }],
                vec![ready("good.txt")],
                1,
                ErrorCode::Conflict,
            ),
        ] {
            report_held_sync_tasks(
                &mut writer,
                label,
                FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                    base_revision: base_rev,
                    task: target,
                    files,
                    snapshot: snapshot(2, tasks),
                }),
            );
            let mut line = Vec::new();
            reports.read_until(b'\n', &mut line).unwrap();
            let FromBridge::Error(error) = decode_from_bridge(&line).unwrap().body else {
                panic!("expected refusal for {label}");
            };
            assert_eq!(error.of.as_ref().unwrap().as_str(), label);
            assert_eq!(error.code, expected_code, "{label}: {error:?}");
            assert!(!error.message.contains("/private"));
            assert!(
                store
                    .held_task("lab/main", "t_woken_fail")
                    .unwrap()
                    .is_none(),
                "{label} must not create unreported card"
            );
            assert_eq!(
                store.held_task("lab/main", "t_team_fail").unwrap().unwrap(),
                team_before,
                "{label} must not promote team card"
            );
            assert_eq!(held_count(), 0, "{label} must not leak held copies");
        }

        // Concurrent insertion during copy of an unreported hold discards copies and preserves newer hold.
        let entered = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::new(std::sync::Barrier::new(2));
        let _hook = held_attachments::install_test_hook(
            &held_dir,
            held_attachments::TestHook::PauseAfterCopy {
                after_copies: 1,
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            },
        );
        report_held_sync_tasks(
            &mut writer,
            "woken-mid-copy",
            FromPlugin::HeldTaskAttachments(HeldTaskAttachmentSnapshot {
                base_revision: 1,
                task: unreported_cand.task.clone(),
                files: vec![ready("good.txt")],
                snapshot: snapshot(2, vec![team.clone(), unreported_cand]),
            }),
        );
        entered.wait();
        assert_eq!(held_count(), 1);
        let home = store.home_of("lab/main").unwrap().unwrap();
        let mut concurrent = held_task_fixture("t_woken_fail", "Concurrent hold");
        concurrent.decision_owner = Some(DecisionOwner::Team);
        concurrent.revision = enclos_protocol::HeldTaskRevision::new("rev-concurrent").unwrap();
        store
            .project_held_report("lab/main", &home, &[team, concurrent], false, None)
            .unwrap();
        let newer = store
            .held_task("lab/main", "t_woken_fail")
            .unwrap()
            .unwrap();
        release.wait();

        let mut line = Vec::new();
        reports.read_until(b'\n', &mut line).unwrap();
        assert!(matches!(
            decode_from_bridge(&line).unwrap().body,
            FromBridge::Error(error)
                if error.of.as_ref().is_some_and(|id| id.as_str() == "woken-mid-copy")
                    && error.code == ErrorCode::Conflict
        ));
        assert_eq!(
            store
                .held_task("lab/main", "t_woken_fail")
                .unwrap()
                .unwrap(),
            newer
        );
        assert_eq!(held_count(), 0);
    }

    #[test]
    fn held_attachment_initial_handover_reconnect_replay() {
        use enclos_protocol::held_task::{
            DecisionOwner, HeldTaskAsk, HeldTaskAttachmentSnapshot, HeldTaskFile, HoldEpisode,
            HoldSnapshot,
        };
        use enclos_protocol::plugin::ErrorCode;

        for (committed, team_baseline) in
            [(true, false), (false, false), (true, true), (false, true)]
        {
            let folder = tempfile::tempdir().unwrap();
            let home = folder.path().join(".enclos-app");
            let inbox = home.join("media");
            std::fs::create_dir_all(&inbox).unwrap();
            std::fs::write(inbox.join("draft.txt"), "Draft").unwrap();
            let bridge = bridge(&home);
            let store = Store::open(&bridge.store).unwrap();
            store.set_host(PERSON).unwrap();
            let (connected, connection) = std::sync::mpsc::channel();
            plugin_with_capabilities(
                &bridge.socket,
                vec![
                    Capability::HeldTasks,
                    Capability::HeldTaskDecisions,
                    Capability::HoldEpisodes,
                    Capability::HeldTaskAttachmentsV1,
                ],
                move |reader, writer| connected.send((reader, writer)).unwrap(),
            );
            let receive = || {
                let (reader, writer) = connection.recv_timeout(Duration::from_secs(5)).unwrap();
                reader
                    .get_ref()
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                (reader, writer)
            };
            bridge.hub.plugin("lab/main").unwrap();
            let (mut reports, mut writer) = receive();
            let snapshot = |revision, tasks| HoldSnapshot {
                revision,
                observed_at: now(),
                truncated: false,
                tasks,
            };
            let mut base_task = held_task_fixture("t_initial_replay", "Initial replay");
            base_task.decision_owner = Some(DecisionOwner::Team);
            base_task.episode = Some(Ok(HoldEpisode {
                id: base_task.revision.clone(),
                started_at: now(),
                reminder_eligible: false,
            }));
            report_held_sync_tasks(
                &mut writer,
                "base",
                FromPlugin::HeldTaskSnapshot(snapshot(
                    1,
                    if team_baseline {
                        vec![base_task.clone()]
                    } else {
                        vec![]
                    },
                )),
            );
            expect_held_sync_report_ack(&mut reports, "base");

            let mut promoted = base_task.clone();
            promoted.decision_owner = Some(DecisionOwner::Person);
            promoted.ask = Some(HeldTaskAsk {
                decision: "Initial replay question?".into(),
                blocked: "Waiting".into(),
                choices: vec!["Go".into()],
                recommended: None,
                settled: false,
                asked: Some(77),
                attachments: vec![],
            });
            let submission = HeldTaskAttachmentSnapshot {
                base_revision: 1,
                task: base_task.task.clone(),
                files: vec![HeldTaskFile::Ready(OutAttachment {
                    file: "draft.txt".into(),
                    mime: "text/plain".into(),
                    name: "draft.txt".into(),
                    size: 5,
                })],
                snapshot: snapshot(2, vec![promoted]),
            };
            if committed {
                report_held_sync_tasks(
                    &mut writer,
                    "initial-req",
                    FromPlugin::HeldTaskAttachments(submission.clone()),
                );
                expect_held_sync_report_ack(&mut reports, "initial-req");
            }
            let before = store.held_task("lab/main", "t_initial_replay").unwrap();
            writer.shutdown(std::net::Shutdown::Both).unwrap();
            let (mut reports, mut writer) = receive();
            std::fs::remove_file(inbox.join("draft.txt")).unwrap();
            report_held_sync_tasks(
                &mut writer,
                "initial-req",
                FromPlugin::HeldTaskAttachments(submission),
            );
            if committed {
                expect_held_sync_report_ack(&mut reports, "initial-req");
            } else {
                let mut line = Vec::new();
                reports.read_until(b'\n', &mut line).unwrap();
                assert!(matches!(
                    decode_from_bridge(&line).unwrap().body,
                    FromBridge::Error(error)
                        if error.of.as_ref().is_some_and(|id| id.as_str() == "initial-req")
                            && error.code == ErrorCode::Conflict
                ));
            }
            assert_eq!(
                store.held_task("lab/main", "t_initial_replay").unwrap(),
                before
            );
        }
    }

    #[test]
    fn held_tasks_sync_v1_omits_a_card_released_while_offline() {
        use enclos_protocol::held_task::{DecisionOwner, HeldTaskState, HoldSnapshot};

        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let (mut reports, mut writer) = held_sync_reporter(
            &bridge,
            vec![Capability::HeldTasks, Capability::HeldTaskDecisions],
        );
        let snapshot = |revision, tasks| {
            FromPlugin::HeldTaskSnapshot(HoldSnapshot {
                revision,
                observed_at: crate::bridge::store::now(),
                truncated: false,
                tasks,
            })
        };
        let mut task = held_task_fixture("t_offline", "Offline");
        task.decision_owner = Some(DecisionOwner::Person);
        report_held_sync_tasks(&mut writer, "held", snapshot(1, vec![task]));
        expect_held_sync_report_ack(&mut reports, "held");

        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) =
            connect_with(&bridge, &phone, PERSON, vec![Capability::HeldTasksSyncV1]);
        request_held_sync(&mut device, 0);
        let before = collect_until_synced(&mut device);
        assert!(before.iter().any(
            |frame| matches!(frame, ToDevice::HeldTasksSyncItem { held_task, .. }
            if held_task.task.as_str() == "t_offline" && held_task.state == HeldTaskState::Held)
        ));
        assert!(before.iter().any(|frame| matches!(
            frame,
            ToDevice::HeldTasksSyncEnd {
                count: 1,
                complete: true,
                ..
            }
        )));
        let Some(ToDevice::Synced { seq }) = before.last() else {
            unreachable!();
        };
        drop(device);
        assert!(eventually(|| !bridge
            .hub
            .devices
            .lock()
            .unwrap()
            .contains_key(&phone.id)));

        report_held_sync_tasks(&mut writer, "released", snapshot(2, vec![]));
        expect_held_sync_report_ack(&mut reports, "released");
        let released = store.held_task("lab/main", "t_offline").unwrap().unwrap();
        assert_eq!(released.info.state, HeldTaskState::Released);

        let (mut device, _) =
            connect_with(&bridge, &phone, PERSON, vec![Capability::HeldTasksSyncV1]);
        request_held_sync(&mut device, *seq);
        let after = collect_until_synced(&mut device);
        let begin = after
            .iter()
            .position(|frame| matches!(frame, ToDevice::HeldTasksSyncBegin { .. }))
            .unwrap();
        let ToDevice::HeldTasksSyncBegin { sync_id, .. } = &after[begin] else {
            unreachable!();
        };
        assert!(
            matches!(&after[begin + 1], ToDevice::HeldTasksSyncEnd { sync_id: end, count: 0, complete: true, .. } if end == sync_id)
        );
        assert!(!after.iter().any(|frame| matches!(frame, ToDevice::HeldTask { held_task } if held_task.task.as_str() == "t_offline")), "{after:?}");
    }

    #[test]
    fn held_tasks_sync_v1_interrupted_session_reconnects_with_a_fresh_transaction() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut reports, mut writer) = held_sync_reporter(&bridge, vec![Capability::HeldTasks]);
        report_held_sync_tasks(
            &mut writer,
            "held",
            FromPlugin::HeldTasks {
                tasks: vec![held_task_fixture("t_kept", "Kept")],
            },
        );
        expect_held_sync_report_ack(&mut reports, "held");

        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) =
            connect_with(&bridge, &phone, PERSON, vec![Capability::HeldTasksSyncV1]);
        *bridge.hub.held_sync_after_begin.lock().unwrap() = Some(Box::new(|stream| {
            stream.shutdown(std::net::Shutdown::Write).unwrap();
        }));
        request_held_sync(&mut device, 0);
        let interrupted = loop {
            match device.receive() {
                Some(ToDevice::HeldTasksSyncBegin { sync_id, .. }) => break sync_id,
                Some(
                    ToDevice::HeldTasksSyncItem { .. }
                    | ToDevice::HeldTasksSyncEnd { .. }
                    | ToDevice::Synced { .. },
                ) => panic!("unexpected completion before begin"),
                Some(_) => {}
                None => panic!("disconnected before begin"),
            }
        };
        assert_eq!(
            device.receive(),
            None,
            "no item, end or synced follows begin"
        );
        assert!(eventually(|| !bridge
            .hub
            .devices
            .lock()
            .unwrap()
            .contains_key(&phone.id)));

        let (mut device, _) =
            connect_with(&bridge, &phone, PERSON, vec![Capability::HeldTasksSyncV1]);
        request_held_sync(&mut device, 0);
        let frames = collect_until_synced(&mut device);
        let begin = frames
            .iter()
            .position(|frame| matches!(frame, ToDevice::HeldTasksSyncBegin { .. }))
            .unwrap();
        let ToDevice::HeldTasksSyncBegin { sync_id, .. } = &frames[begin] else {
            unreachable!();
        };
        assert_ne!(*sync_id, interrupted);
        assert!(
            matches!(&frames[begin + 1], ToDevice::HeldTasksSyncItem { sync_id: item, index: 0, held_task } if item == sync_id && held_task.task.as_str() == "t_kept")
        );
        assert!(
            matches!(&frames[begin + 2], ToDevice::HeldTasksSyncEnd { sync_id: end, count: 1, complete: true, .. } if end == sync_id)
        );
    }

    #[test]
    fn held_tasks_sync_v1_report_at_cut_can_commit_before_end_but_card_follows_synced() {
        use enclos_protocol::held_task::HeldTaskState;

        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        Store::open(&bridge.store)
            .unwrap()
            .set_host(PERSON)
            .unwrap();
        let (mut reports, mut writer) = held_sync_reporter(&bridge, vec![Capability::HeldTasks]);
        report_held_sync_tasks(
            &mut writer,
            "held",
            FromPlugin::HeldTasks {
                tasks: vec![held_task_fixture("t_race", "Race")],
            },
        );
        expect_held_sync_report_ack(&mut reports, "held");

        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) =
            connect_with(&bridge, &phone, PERSON, vec![Capability::HeldTasksSyncV1]);
        let mut racing_writer = writer.try_clone().unwrap();
        bridge.hub.held_sync_order.lock().unwrap().at_cut = Some(Box::new(move || {
            // Submit while the cut still holds the ordering lock.
            report_held_sync_tasks(
                &mut racing_writer,
                "released",
                FromPlugin::HeldTasks { tasks: vec![] },
            );
        }));
        *bridge.hub.held_sync_after_begin.lock().unwrap() = Some(Box::new(move |_| {
            // The producer has stored and queued the release before the item and end.
            expect_held_sync_report_ack(&mut reports, "released");
        }));

        request_held_sync(&mut device, 0);
        let frames = collect_until_synced(&mut device);
        let begin = frames
            .iter()
            .position(|frame| matches!(frame, ToDevice::HeldTasksSyncBegin { .. }))
            .unwrap();
        let [
            ToDevice::HeldTasksSyncBegin { sync_id, .. },
            ToDevice::HeldTasksSyncItem {
                sync_id: item,
                index: 0,
                held_task,
            },
            ToDevice::HeldTasksSyncEnd {
                sync_id: end,
                count: 1,
                complete: true,
                ..
            },
            ToDevice::Synced { .. },
        ] = &frames[begin..]
        else {
            panic!("expected uninterrupted snapshot and synced: {frames:?}");
        };
        assert_eq!(item, sync_id);
        assert_eq!(end, sync_id);
        assert_eq!(held_task.task.as_str(), "t_race");
        assert_eq!(held_task.state, HeldTaskState::Held);
        assert!(!frames[..begin].iter().any(|frame| matches!(frame, ToDevice::HeldTask { held_task } if held_task.task.as_str() == "t_race" && held_task.state == HeldTaskState::Released)));
        assert!(
            matches!(device.receive(), Some(ToDevice::HeldTask { held_task: released })
            if released.task == held_task.task && released.state == HeldTaskState::Released && released.revision == held_task.revision + 1)
        );
    }

    #[test]
    fn held_tasks_sync_v1_capability_compatibility_and_non_host_isolation() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        store
            .conversation("home.lab.main", "lab", "main", PERSON)
            .unwrap();
        store
            .report_held_tasks(
                "lab/main",
                "home.lab.main",
                &[held_task_fixture("t_1", "Task 1")],
            )
            .unwrap();

        // 1. Old host device (does not advertise held_tasks.sync.v1) sees legacy stream unchanged.
        let phone = paired(&bridge, "n-pixel");
        let (mut legacy, auth) = connect(&bridge, &phone);
        assert!(matches!(
            auth,
            Some(ToDevice::Authenticated { capabilities, .. })
                if !capabilities.iter().any(|c| c == enclos_protocol::device::HELD_TASKS_SYNC_V1)
        ));
        legacy.send(
            "sync-legacy",
            FromDevice::Sync {
                since: 0,
                open_items: false,
            },
        );
        let frames = collect_until_synced(&mut legacy);
        assert!(
            frames
                .iter()
                .any(|f| matches!(f, ToDevice::HeldTask { held_task } if held_task.task.as_str() == "t_1")),
            "legacy peer should still receive HeldTask: {frames:?}"
        );
        assert!(
            !frames.iter().any(|f| matches!(
                f,
                ToDevice::HeldTasksSyncBegin { .. }
                    | ToDevice::HeldTasksSyncItem { .. }
                    | ToDevice::HeldTasksSyncEnd { .. }
            )),
            "legacy peer must not receive held_tasks.sync.* frames"
        );

        // 2. Non-host person advertising held_tasks.sync.v1 gets no confirmation and no transaction.
        let guest_login = "guest@example.com";
        *bridge.whois_login.lock().unwrap() = guest_login.into();
        let guest_phone = paired_as(&bridge, "n-pixel", guest_login);
        let (mut guest, guest_auth) = connect_with(
            &bridge,
            &guest_phone,
            guest_login,
            vec![Capability::HeldTasksSyncV1],
        );
        assert!(matches!(
            guest_auth,
            Some(ToDevice::Authenticated { capabilities, .. })
                if !capabilities.iter().any(|c| c == enclos_protocol::device::HELD_TASKS_SYNC_V1)
        ));
        guest.send(
            "sync-guest",
            FromDevice::Sync {
                since: 0,
                open_items: false,
            },
        );
        let guest_frames = collect_until_synced(&mut guest);
        assert!(
            !guest_frames.iter().any(|f| matches!(
                f,
                ToDevice::HeldTasksSyncBegin { .. }
                    | ToDevice::HeldTasksSyncItem { .. }
                    | ToDevice::HeldTasksSyncEnd { .. }
            )),
            "non-host must receive no authoritative held_tasks.sync transaction: {guest_frames:?}"
        );
    }

    #[test]
    fn held_tasks_sync_v1_complete_empty_nonempty_and_host_change() {
        use enclos_protocol::held_task::HeldTaskState;

        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        store
            .conversation("home.lab.main", "lab", "main", PERSON)
            .unwrap();

        let phone = paired(&bridge, "n-pixel");
        let (mut device, auth) =
            connect_with(&bridge, &phone, PERSON, vec![Capability::HeldTasksSyncV1]);
        assert!(matches!(
            auth,
            Some(ToDevice::Authenticated { capabilities, .. })
                if capabilities.iter().any(|c| c == enclos_protocol::device::HELD_TASKS_SYNC_V1)
        ));

        // 1. Complete empty snapshot.
        device.send(
            "sync-empty",
            FromDevice::Sync {
                since: 0,
                open_items: false,
            },
        );
        let empty_frames = collect_until_synced(&mut device);
        let begin_pos = empty_frames
            .iter()
            .position(|f| matches!(f, ToDevice::HeldTasksSyncBegin { .. }))
            .expect("missing begin");
        let end_pos = empty_frames
            .iter()
            .position(|f| matches!(f, ToDevice::HeldTasksSyncEnd { .. }))
            .expect("missing end");
        assert_eq!(end_pos, begin_pos + 1);
        let ToDevice::HeldTasksSyncBegin {
            sync_id: begin_id,
            scope_version,
            states,
        } = &empty_frames[begin_pos]
        else {
            unreachable!()
        };
        assert_eq!(*scope_version, 1);
        assert_eq!(*states, vec![HeldTaskState::Held, HeldTaskState::Answered]);
        assert_eq!(
            empty_frames[end_pos],
            ToDevice::HeldTasksSyncEnd {
                sync_id: begin_id.clone(),
                scope_version: 1,
                states: vec![HeldTaskState::Held, HeldTaskState::Answered],
                count: 0,
                complete: true,
            }
        );

        // 2. Nonempty snapshot: held + answered, excluding released; history precedes begin.
        store
            .report_held_tasks(
                "lab/main",
                "home.lab.main",
                &[
                    held_task_fixture("t_held", "Held task"),
                    held_task_fixture("t_ans", "Answered task"),
                    held_task_fixture("t_rel", "Released task"),
                ],
            )
            .unwrap();
        let ans_rev = store
            .held_task("lab/main", "t_ans")
            .unwrap()
            .unwrap()
            .info
            .revision;
        store
            .answer_held_task("lab/main", "t_ans", ans_rev, "Go ahead")
            .unwrap();
        store
            .report_held_tasks(
                "lab/main",
                "home.lab.main",
                &[
                    held_task_fixture("t_held", "Held task"),
                    held_task_fixture("t_ans", "Answered task"),
                ],
            )
            .unwrap();

        device.send(
            "sync-nonempty",
            FromDevice::Sync {
                since: 0,
                open_items: false,
            },
        );
        let frames = collect_until_synced(&mut device);
        let begin_pos = frames
            .iter()
            .position(|f| matches!(f, ToDevice::HeldTasksSyncBegin { .. }))
            .expect("missing begin");
        let end_pos = frames
            .iter()
            .position(|f| matches!(f, ToDevice::HeldTasksSyncEnd { .. }))
            .expect("missing end");
        // Every history message and legacy HeldTask from history must precede `begin`.
        assert!(
            !frames[begin_pos..]
                .iter()
                .any(|f| matches!(f, ToDevice::Message(_) | ToDevice::HeldTask { .. })),
            "no history message or pre-cut HeldTask may follow begin: {frames:?}"
        );
        let ToDevice::HeldTasksSyncBegin { sync_id, .. } = &frames[begin_pos] else {
            unreachable!()
        };
        let items: Vec<(u32, &str, HeldTaskState)> = frames[begin_pos + 1..end_pos]
            .iter()
            .map(|f| match f {
                ToDevice::HeldTasksSyncItem {
                    sync_id: item_id,
                    index,
                    held_task,
                } => {
                    assert_eq!(item_id, sync_id);
                    (*index, held_task.task.as_str(), held_task.state)
                }
                other => panic!("unexpected frame between begin and end: {other:?}"),
            })
            .collect();
        assert_eq!(
            items,
            vec![
                (0, "t_held", HeldTaskState::Held),
                (1, "t_ans", HeldTaskState::Answered),
            ]
        );
        assert_eq!(
            frames[end_pos],
            ToDevice::HeldTasksSyncEnd {
                sync_id: sync_id.clone(),
                scope_version: 1,
                states: vec![HeldTaskState::Held, HeldTaskState::Answered],
                count: 2,
                complete: true,
            }
        );

        // 3. Host-person change mid-session: former host receives no authoritative transaction.
        store.set_host("new-host@example.com").unwrap();
        device.send(
            "sync-after-host-change",
            FromDevice::Sync {
                since: 0,
                open_items: false,
            },
        );
        let after_change = collect_until_synced(&mut device);
        assert!(
            !after_change.iter().any(|f| matches!(
                f,
                ToDevice::HeldTasksSyncBegin { .. }
                    | ToDevice::HeldTasksSyncItem { .. }
                    | ToDevice::HeldTasksSyncEnd { .. }
            )),
            "former host must not receive held_tasks.sync.* after host change: {after_change:?}"
        );
    }

    #[test]
    fn held_tasks_sync_v1_aborts_on_unreadable_and_oversized_cards() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        store
            .conversation("home.lab.main", "lab", "main", PERSON)
            .unwrap();
        store
            .report_held_tasks(
                "lab/main",
                "home.lab.main",
                &[
                    held_task_fixture("t_ok", "Valid card"),
                    held_task_fixture("t_bad", "Bad card"),
                ],
            )
            .unwrap();

        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) =
            connect_with(&bridge, &phone, PERSON, vec![Capability::HeldTasksSyncV1]);

        // 1. Corrupt row in held_tasks -> must abort with complete: false and 0 items.
        rusqlite::Connection::open(&bridge.store)
            .unwrap()
            .execute(
                "UPDATE held_tasks SET body = '{\"not\":\"valid\"}' WHERE task = 't_bad'",
                [],
            )
            .unwrap();
        device.send(
            "sync-corrupt",
            FromDevice::Sync {
                since: 0,
                open_items: false,
            },
        );
        let corrupt_frames = collect_until_synced(&mut device);
        assert!(
            !corrupt_frames
                .iter()
                .any(|f| matches!(f, ToDevice::HeldTasksSyncItem { .. })),
            "aborted snapshot must not send partial items"
        );
        assert!(
            corrupt_frames.iter().any(|f| matches!(
                f,
                ToDevice::HeldTasksSyncEnd {
                    count: 0,
                    complete: false,
                    ..
                }
            )),
            "corrupt row must emit complete: false: {corrupt_frames:?}"
        );
        // The device still gets each card it can read, on its own, before
        // the transaction that says it is incomplete.
        let begin = corrupt_frames
            .iter()
            .position(|f| matches!(f, ToDevice::HeldTasksSyncBegin { .. }))
            .expect("begin");
        assert!(
            corrupt_frames[..begin].iter().any(
                |f| matches!(f, ToDevice::HeldTask { held_task } if held_task.task.as_str() == "t_ok")
            ),
            "the readable card goes on its own: {corrupt_frames:?}"
        );

        // 2. Oversized card exceeding MAX_DEVICE_MESSAGE -> must abort with complete: false.
        let huge = "x".repeat(enclos_protocol::device::MAX_DEVICE_MESSAGE);
        let mut oversized = held_task_fixture("t_bad", "Oversized");
        oversized.reason = huge;
        let oversized_json = serde_json::to_string(&oversized).unwrap();
        rusqlite::Connection::open(&bridge.store)
            .unwrap()
            .execute(
                "UPDATE held_tasks SET body = ?1 WHERE task = 't_bad'",
                [oversized_json],
            )
            .unwrap();
        device.send(
            "sync-oversized",
            FromDevice::Sync {
                since: 0,
                open_items: false,
            },
        );
        let oversized_frames = collect_until_synced(&mut device);
        assert!(
            !oversized_frames
                .iter()
                .any(|f| matches!(f, ToDevice::HeldTasksSyncItem { .. })),
            "oversized abort must not send partial items"
        );
        assert!(
            oversized_frames.iter().any(|f| matches!(
                f,
                ToDevice::HeldTasksSyncEnd {
                    count: 0,
                    complete: false,
                    ..
                }
            )),
            "oversized item must emit complete: false: {oversized_frames:?}"
        );
        let begin = oversized_frames
            .iter()
            .position(|f| matches!(f, ToDevice::HeldTasksSyncBegin { .. }))
            .expect("begin");
        assert!(
            oversized_frames[..begin].iter().any(
                |f| matches!(f, ToDevice::HeldTask { held_task } if held_task.task.as_str() == "t_ok")
            ),
            "the card that fits goes on its own: {oversized_frames:?}"
        );
    }

    #[test]
    /// On a real session, with real card writers: an answer written while
    /// the sync waits for the ordering lock goes out before `begin` and is
    /// in the snapshot; an answer started at the cut goes out after `end`
    /// and `synced`, and is not in the snapshot.
    fn held_tasks_sync_v1_orders_real_writers_around_the_transaction() {
        use enclos_protocol::held_task::{HeldTaskAnswer, HeldTaskAsk, HeldTaskState};

        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        store
            .conversation("home.lab.main", "lab", "main", PERSON)
            .unwrap();
        let asked = |id: &str| enclos_protocol::held_task::HeldTask {
            ask: Some(HeldTaskAsk {
                decision: "Allow one more hour?".into(),
                blocked: "Both coding runs are used up.".into(),
                choices: vec!["Allow one fix".into(), "Keep paused".into()],
                recommended: Some(0),
                settled: false,
                asked: None,
                attachments: vec![],
            }),
            ..held_task_fixture(id, id)
        };
        store
            .report_held_tasks("lab/main", "home.lab.main", &[asked("t_1"), asked("t_2")])
            .unwrap();

        let phone = paired(&bridge, "n-pixel");
        let (mut device, _) =
            connect_with(&bridge, &phone, PERSON, vec![Capability::HeldTasksSyncV1]);
        let phone = store.device(&phone.id).unwrap().unwrap();
        let answer = |hub: Arc<Hub>, phone: Device, task: &'static str| {
            std::thread::spawn(move || {
                let store = hub.store().unwrap();
                hub.held_task_answer(
                    &store,
                    &phone,
                    PERSON,
                    &MessageId::new(format!("tap-{task}")).unwrap(),
                    &held_tasks::ResumeRequest {
                        agent: "lab/main".into(),
                        task: enclos_protocol::HeldTaskId::new(task).unwrap(),
                        revision: 0,
                    },
                    &HeldTaskAnswer::Choice { index: 0 },
                )
                .unwrap();
            })
        };

        // t_2's answer stops between its write and its frames; t_1's starts
        // at the cut.
        let (inside, in_section) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let late = Arc::new(Mutex::new(None));
        {
            let late = Arc::clone(&late);
            let (hub, phone) = (Arc::clone(&bridge.hub), phone.clone());
            let mut order = bridge.hub.held_sync_order.lock().unwrap();
            order.before_enqueue = Some(Box::new(move || {
                inside.send(()).unwrap();
                released.recv().unwrap();
            }));
            order.at_cut = Some(Box::new(move || {
                *late.lock().unwrap() = Some(answer(hub, phone, "t_1"));
                std::thread::sleep(Duration::from_millis(100));
            }));
        }
        let early = answer(Arc::clone(&bridge.hub), phone.clone(), "t_2");
        in_section
            .recv_timeout(Duration::from_secs(5))
            .expect("t_2's answer in its critical section");
        device.send(
            "sync-ordered",
            FromDevice::Sync {
                since: 0,
                open_items: false,
            },
        );
        std::thread::sleep(Duration::from_millis(200));
        release.send(()).unwrap();
        early.join().unwrap();
        let frames = collect_until_synced(&mut device);
        late.lock()
            .unwrap()
            .take()
            .expect("t_1's answer started at the cut")
            .join()
            .unwrap();

        let begin = frames
            .iter()
            .position(|f| matches!(f, ToDevice::HeldTasksSyncBegin { .. }))
            .expect("begin");
        let end = frames
            .iter()
            .position(|f| matches!(f, ToDevice::HeldTasksSyncEnd { .. }))
            .expect("end");
        let card_at = |task: &str| {
            frames.iter().position(|f| {
                matches!(f, ToDevice::HeldTask { held_task }
                    if held_task.task.as_str() == task && held_task.state == HeldTaskState::Answered)
            })
        };
        assert!(
            card_at("t_2").is_some_and(|at| at < begin),
            "the answer written before the cut goes before begin: {frames:?}"
        );
        assert_eq!(card_at("t_1"), None, "nothing of the later answer yet");
        let items: Vec<(&str, HeldTaskState)> = frames[begin + 1..end]
            .iter()
            .map(|f| match f {
                ToDevice::HeldTasksSyncItem { held_task, .. } => {
                    (held_task.task.as_str(), held_task.state)
                }
                other => panic!("only items between begin and end, not {other:?}"),
            })
            .collect();
        assert_eq!(
            items,
            [
                ("t_1", HeldTaskState::Held),
                ("t_2", HeldTaskState::Answered)
            ]
        );
        assert!(matches!(
            frames[end],
            ToDevice::HeldTasksSyncEnd {
                count: 2,
                complete: true,
                ..
            }
        ));
        assert!(matches!(frames.last(), Some(ToDevice::Synced { .. })));
        assert!(end < frames.len() - 1, "synced comes after end");

        // After `synced`: t_1's answer, as it was written after the cut.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < deadline, "t_1's answer never came");
            match device.receive() {
                Some(ToDevice::HeldTask { held_task }) if held_task.task.as_str() == "t_1" => {
                    assert_eq!(held_task.state, HeldTaskState::Answered);
                    assert_eq!(held_task.revision, 1);
                    break;
                }
                Some(
                    frame @ (ToDevice::HeldTasksSyncBegin { .. }
                    | ToDevice::HeldTasksSyncItem { .. }
                    | ToDevice::HeldTasksSyncEnd { .. }),
                ) => panic!("no transaction frame after synced: {frame:?}"),
                _ => {}
            }
        }
    }
}
