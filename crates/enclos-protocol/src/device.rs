//! The device leg's messages (`docs/protocol.md`, Messages after the
//! handshake), each inside a Noise transport message. Bytes travel as
//! base64url text ([`crate::pairing::encode`]).

use serde::{Deserialize, Serialize};

use crate::envelope::{DecodeError, Envelope, decode, encode_line};
use crate::ids::{ConversationId, HeldTaskId, MAX_ID_BYTES, MessageId, QuestionId};
use crate::noise::MAX_NOISE_MESSAGE;
use crate::plugin::{Capability, Command, ErrorBody, ToolStep};

/// What a device sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum FromDevice {
    #[serde(rename = "held_tasks.status")]
    HeldTaskStatusGet { agent: String },
    #[serde(rename = "feature_progress.get")]
    FeatureProgressGet { agent: String },
    #[serde(rename = "held_task.get")]
    HeldTaskGet { agent: String, task: HeldTaskId },
    /// Open the native board of the exact held task and revision shown to
    /// the host's person on a paired device.
    #[serde(rename = "held_task.board")]
    HeldTaskBoard {
        agent: String,
        task: HeldTaskId,
        revision: u64,
    },
    /// Hide only this reminder; no native request is resolved or resumed.
    #[serde(rename = "open_item.dismiss")]
    OpenItemDismiss {
        kind: crate::open_items::OpenItemKind,
        item: String,
        #[serde(default)]
        agent: Option<String>,
        version: String,
    },
    /// Close discovery of an expired information question; native state stays expired.
    #[serde(rename = "question.close")]
    QuestionClose { question: QuestionId, revision: u64 },
    #[serde(rename = "question.answer")]
    QuestionAnswer {
        question: QuestionId,
        revision: u64,
        answer: crate::question::QuestionAnswer,
    },
    /// Resume a held task: the host's person, on a still-paired device,
    /// at the card's current revision.
    #[serde(rename = "held_task.resume")]
    HeldTaskResume {
        agent: String,
        task: HeldTaskId,
        revision: u64,
    },
    /// Answer a held task from its card (ADR 0073): the host's
    /// person, on a still-paired device, at the card's current revision.
    /// The bridge gives the agent the person's message; it changes nothing
    /// on the runtime itself.
    #[serde(rename = "held_task.answer")]
    HeldTaskAnswer {
        agent: String,
        task: HeldTaskId,
        revision: u64,
        answer: crate::held_task::HeldTaskAnswer,
    },
    /// The detail of a task the bridge keeps (`task.detail`): the host's
    /// person, on a still-paired device, from an agent whose channel
    /// announces `task_details`.
    #[serde(rename = "task.get")]
    TaskGet {
        /// The assignee, `<sandbox>/<agent>`.
        agent: String,
        /// The task's id.
        task: String,
    },
    #[serde(rename = "agent.name.get")]
    AgentNameGet { agent: String },
    #[serde(rename = "agent.name.set")]
    AgentNameSet(crate::agent_name::NameSet),
    #[serde(rename = "routine.request")]
    RoutineRequest {
        agent: String,
        #[serde(flatten)]
        request: crate::routine::RoutineRequest,
    },
    /// The agent's model, its runtime's providers and their models, or a
    /// change of it: the host's person only, for an agent whose channel
    /// has `model`.
    #[serde(rename = "model.request")]
    ModelRequest {
        agent: String,
        #[serde(flatten)]
        request: crate::model::ModelRequest,
    },
    #[serde(rename = "agent.avatar.get")]
    AgentAvatarGet { agent: String },
    #[serde(rename = "agent.avatar.set")]
    AgentAvatarSet(crate::avatar::AvatarSet),
    #[serde(rename = "sandbox.policy.get")]
    SandboxPolicyGet { sandbox: String },
    #[serde(rename = "sandbox.policy.preview")]
    SandboxPolicyPreview {
        sandbox: String,
        base: String,
        change: crate::policy::PolicyChange,
    },
    #[serde(rename = "sandbox.policy.apply")]
    SandboxPolicyApply {
        sandbox: String,
        #[serde(flatten)]
        edit: crate::policy::PolicyApply,
    },
    /// First after the handshake of a paired device: its id on this host
    /// and its hardware key's DER signature of the handshake hash for
    /// `auth` ([`crate::pairing::Signed::Auth`]).
    #[serde(rename = "auth")]
    Auth {
        device: String,
        sig: String,
        /// Optional per-connection capabilities. Old auth packets default
        /// to none; old bridges ignore this additive field.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        capabilities: Vec<Capability>,
    },
    /// First after the handshake of a device that is pairing.
    #[serde(rename = "pair.request")]
    PairRequest {
        name: String,
        /// Its P-256 public key, SEC1.
        device_key: String,
        /// HMAC-SHA256 of the handshake hash, keyed with the code.
        proof: String,
        /// Its hardware key's DER signature of the handshake hash for
        /// pairing ([`crate::pairing::Signed::Pair`]): it holds the key it
        /// asks to pair.
        sig: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        push: Option<PushToken>,
    },
    #[serde(rename = "approval.decide")]
    ApprovalDecide {
        request: String,
        revision: String,
        approve: bool,
    },
    /// Removes a request from attention without granting or denying access.
    #[serde(rename = "approval.close")]
    ApprovalClose { request: String },
    #[serde(rename = "audit")]
    Audit {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before: Option<u64>,
    },
    /// What each agent used in the person's conversations since `since`
    /// (Unix seconds), from the hour that holds it: answered `usage.report`,
    /// by a bridge whose `authenticated` names [`USAGE`].
    #[serde(rename = "usage.get")]
    UsageGet {
        since: u64,
        /// A series per agent, in buckets of this many seconds (one of
        /// [`crate::usage::BUCKETS`]), from a bridge that names
        /// [`USAGE_SERIES`]; none without.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bucket: Option<u32>,
        /// The device's offset from UTC in seconds, so that days start at
        /// its midnight.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offset: Option<i32>,
        /// Only this sandbox's agents, from a bridge that names
        /// [`USAGE_COST`]: with a bucket, the report's `sum` is their
        /// usage over time, summed, with its cost.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sandbox: Option<String>,
        /// Only this agent of `sandbox`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
        /// Costs too, from a bridge that names [`USAGE_COST`]: each agent's
        /// and each sandbox's, its rows the fewer for it
        /// ([`crate::usage::MAX_COSTED_AGENTS`]). A window of one sandbox
        /// or agent has them whatever this says. A device that shows no
        /// cost leaves it out, and gets the report it always did.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        cost: bool,
    },
    #[serde(rename = "agents")]
    Agents,
    /// Asks which of the person's agents the host confirmed removed: the
    /// bridge answers `agents.removed.list` (ADR 0067).
    #[serde(rename = "agents.removed")]
    AgentsRemoved,
    /// Forgets a removed agent: its Home and every direct conversation of
    /// the host's person with it are deleted (ADR 0067).
    #[serde(rename = "agent.forget")]
    AgentForget {
        /// `<sandbox>/<agent>`.
        agent: String,
    },
    #[serde(rename = "sandboxes")]
    Sandboxes,
    #[serde(rename = "runtimes")]
    Runtimes,
    #[serde(rename = "sandbox.create")]
    SandboxCreate { sandbox: String, template: String },
    #[serde(rename = "runtime.install")]
    RuntimeInstall { sandbox: String, runtime: String },
    /// Reads what updating the sandbox's runtime would interrupt, and
    /// changes nothing (ADR 0074).
    #[serde(rename = "runtime.update.preview")]
    RuntimeUpdatePreview { sandbox: String },
    /// The person confirmed the update `preview` showed. This message's id
    /// is the operation's: sent again with the same fields, it is answered
    /// with what became of the operation and starts nothing.
    #[serde(rename = "runtime.update")]
    RuntimeUpdate { sandbox: String, preview: String },
    /// Asks what became of the update this device started with message
    /// `operation`.
    #[serde(rename = "runtime.update.status")]
    RuntimeUpdateStatus {
        sandbox: String,
        operation: MessageId,
    },
    /// Asks what updating enclos on this host would do, and changes nothing
    /// (ADR 0093, proposed).
    #[serde(rename = "host.update.preview")]
    HostUpdatePreview(host_update_v1::PreviewRequest),
    /// Asks the same of the track it names, whichever one the host follows.
    /// The host's own choice is neither read nor changed.
    #[serde(rename = "host.update.track_preview")]
    HostUpdateTrackPreview(host_update_v1::TrackPreviewRequest),
    /// Asks either of the two, with what the host verified of the offered
    /// archive. Only from a device that named
    /// [`HOST_UPDATE_VERIFIED_PREVIEW_V1`] in its `auth`.
    #[serde(rename = "host.update.verified_preview")]
    HostUpdateVerifiedPreview(crate::host_update_verified::VerifiedPreviewRequest),
    #[serde(rename = "host.update.confirm")]
    HostUpdateConfirm(host_update_v1::Confirm),
    #[serde(rename = "host.update.status")]
    HostUpdateStatus(host_update_v1::Status),
    /// Pause the named sandboxes, or every sandbox of this host when
    /// `sandboxes` is absent. Live and correlated; never queued offline.
    #[serde(rename = "pause")]
    Pause {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<u64>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_non_null_sandboxes"
        )]
        sandboxes: Option<Vec<String>>,
    },
    /// Resume the named members, or every member when `sandboxes` is absent.
    #[serde(rename = "resume")]
    Resume {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<u64>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_non_null_sandboxes"
        )]
        sandboxes: Option<Vec<String>>,
    },
    #[serde(rename = "conversation.new")]
    ConversationNew {
        conversation: ConversationId,
        agent: String,
    },
    /// Starts a group with two to six agents of one sandbox.
    #[serde(rename = "group.new")]
    GroupNew {
        conversation: ConversationId,
        /// `<sandbox>/<agent>` each.
        members: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
    },
    /// Stops a group's discussion; what was said stays.
    #[serde(rename = "group.stop")]
    GroupStop { conversation: ConversationId },
    #[serde(rename = "message.send")]
    MessageSend {
        conversation: ConversationId,
        text: String,
        /// To be answered aloud, as a spoken turn whose words need no
        /// transcription (ADR 0085, proposed).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        spoken: bool,
        /// The voice conversation it is a turn of; or, not `spoken` and a
        /// `summary`, the request for that conversation's summary. A bridge
        /// that names [`VOICE_CONVERSATIONS`] in `authenticated` takes it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        voice: Option<crate::voice::VoiceConversation>,
    },
    /// A message with files (ADR 0076, proposed): its text and the files it
    /// carries, whose bytes follow on this connection in `message.part`s
    /// naming this message's id. A bridge that names [`MESSAGE_BEGIN`] in
    /// `authenticated` takes it.
    #[serde(rename = "message.begin")]
    MessageBegin(crate::incoming::Begin),
    /// The next bytes of a file of the message being sent.
    #[serde(rename = "message.part")]
    MessagePart(crate::incoming::Part),
    /// Names the conversation; an empty `title` clears the name, and the
    /// runtime may name it again.
    #[serde(rename = "conversation.rename")]
    ConversationRename {
        conversation: ConversationId,
        title: String,
    },
    /// The person read the conversation up to message `seq`, on this
    /// device: the bridge keeps it, for their other devices and the next.
    #[serde(rename = "conversation.read")]
    ConversationRead {
        conversation: ConversationId,
        seq: i64,
    },
    /// Changes only whether the owner's conversation appears in active lists.
    #[serde(rename = "conversation.archive")]
    ConversationArchive {
        conversation: ConversationId,
        archived: bool,
    },
    /// Permanently deletes an owned conversation and its runtime sessions.
    #[serde(rename = "conversation.delete")]
    ConversationDelete { conversation: ConversationId },
    /// The bytes of an attachment of one of the person's messages, from
    /// `offset`: the bridge answers with one `attachment.data`.
    #[serde(rename = "attachment.get")]
    AttachmentGet { attachment: String, offset: u64 },
    /// Lists the files in a sandbox's artefacts folder (ADR 0078):
    /// answered with one or more `artefacts.list` frames, by a bridge whose
    /// `authenticated` names [`ARTEFACTS`].
    #[serde(rename = "artefacts")]
    Artefacts { sandbox: String },
    /// Asks for the bytes of a file in a sandbox's artefacts folder, from
    /// `offset`. No bridge fetches artefacts: it is always answered with an
    /// `error` (`unsupported` once the person is authorized), never with
    /// `artefact.data`.
    #[serde(rename = "artefact.get")]
    ArtefactGet {
        sandbox: String,
        artefact: String,
        offset: u64,
    },
    #[serde(rename = "sync")]
    Sync {
        since: i64,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        open_items: bool,
    },
    #[serde(rename = "push.token")]
    PushTokenUpdate(PushToken),
    /// The person forgets this host on the device: the bridge unpairs the
    /// device, acknowledges, and ends the connection.
    #[serde(rename = "device.forget")]
    DeviceForget,
    #[serde(rename = "ack")]
    Ack { of: MessageId },
    #[serde(rename = "error")]
    Error(ErrorBody),
}

/// Deserializes `sandboxes` when the key is present: requires an array of
/// strings and refuses explicit `null` so a nil-encoding client can never
/// widen a subset request into a host-wide pause or resume. Absent uses
/// `#[serde(default)]` (`None`).
fn deserialize_non_null_sandboxes<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<String>::deserialize(deserializer).map(Some)
}

/// The host feature of closing a policy request: the message type a device
/// sends to close one, advertised in `authenticated`'s capabilities.
pub const APPROVAL_CLOSE: &str = "approval.close";
/// The host capability that says the bridge answers `usage.get`.
pub const USAGE: &str = "usage";
/// The host capability that says it answers with series over time
/// (`usage.get`'s `bucket`).
pub const USAGE_SERIES: &str = "usage.series";
/// The host capability that says it estimates what usage cost (issue
/// #343): each agent's and sandbox's cost, and a window of one sandbox or
/// agent (`usage.get`'s `sandbox` and `agent`) with its sum over time.
pub const USAGE_COST: &str = "usage.cost";

/// The host feature of forgetting a removed agent (ADR 0067):
/// the message type a device sends to forget one, advertised in
/// `authenticated`'s capabilities.
pub const AGENT_FORGET: &str = "agent.forget";
/// The bridge can open a held task's board through its HTTPS origin.
pub const HELD_TASK_BOARD: &str = "held_task.board";
/// The bridge takes a person's answer to a held card (ADR 0073).
pub const HELD_TASK_ANSWER: &str = "held_task.answer";
/// The bridge takes a message with files (`message.begin`, ADR 0076,
/// proposed), for an agent whose capabilities name `incoming_files`.
pub const MESSAGE_BEGIN: &str = "message.begin";
/// The bridge keeps which voice conversation a message is part of (`voice`,
/// ADR 0085, proposed).
pub const VOICE_CONVERSATIONS: &str = "voice.conversations";
/// The bridge offers host-level `pause`/`resume` to the host's person, and
/// a device that declares it receives `pause.state`.
pub const PAUSE: &str = "pause";
/// The bridge accepts `pause`/`resume` with a `sandboxes` subset field,
/// offered to the host's person only.
pub const PAUSE_SUBSET: &str = "pause.subset";
/// The bridge supports the opted-in, connection-scoped complete held-task
/// snapshot transaction (`held_tasks.sync.begin`/`item`/`end`) for the
/// authenticated host person.
pub const HELD_TASKS_SYNC_V1: &str = "held_tasks.sync.v1";
pub const HELD_TASK_ATTACHMENTS_V1: &str = "held_task_attachments.v1";
/// Scope version for `held_tasks.sync.v1` (`held` + `answered` cards).
pub const HELD_TASKS_SYNC_SCOPE_VERSION: u32 = 1;
/// Exact fixed lifecycle states covered by `held_tasks.sync.v1` scope version 1.
pub const HELD_TASKS_SYNC_STATES: [crate::held_task::HeldTaskState; 2] = [
    crate::held_task::HeldTaskState::Held,
    crate::held_task::HeldTaskState::Answered,
];
/// Maximum number of cards a single `held_tasks.sync.v1` complete transaction
/// may carry; exceeding it aborts completeness rather than omitting cards.
pub const MAX_HELD_TASKS_SYNC_ITEMS: usize = 1024;
/// The bridge lists a sandbox's artefacts folder (`artefacts`, ADR 0078).
/// It names the list alone, not a fetch: every bridge refuses
/// `artefact.get`.
pub const ARTEFACTS: &str = "artefacts";

/// The bridge sends the person's open items (`sync`'s `open_items`).
pub const OPEN_ITEMS: &str = "open_items";
/// The bridge reads a held task's detail (`held_task.get`).
pub const HELD_TASK_GET: &str = "held_task.get";
/// The bridge takes the dismissal of an open item (`open_item.dismiss`).
pub const OPEN_ITEM_DISMISS: &str = "open_item.dismiss";
/// The bridge closes an ordinary question that needs no answer
/// (`question.close`).
pub const QUESTION_CLOSE: &str = "question.close";
/// The bridge carries a message's `suggested_replies`.
pub const SUGGESTED_REPLIES: &str = "suggested_replies";
/// The bridge answers `audit` with the host's audit pages.
pub const AUDIT: &str = "audit";
/// The bridge keeps held decisions quiet for a device that names the same
/// word in its `auth` (ADR 0080).
pub const HELD_TASK_DECISIONS: &str = "held_task_decisions";
/// The bridge answers `feature_progress.get`.
pub const FEATURE_PROGRESS_GET: &str = "feature_progress.get";
/// The bridge creates sandboxes and installs runtimes for the host's person.
pub const SANDBOXES: &str = "sandboxes";
/// The bridge previews, runs and reports runtime updates for the host's
/// person (ADR 0074).
pub const RUNTIME_UPDATE: &str = "runtime.update";
/// The host supports preview, confirmation and status for enclos itself.
pub const HOST_UPDATE: &str = "host.update";
/// The host answers `host.update.track_preview`: a preview of the track the
/// device names, which nothing can confirm.
pub const HOST_UPDATE_TRACK_PREVIEW: &str = "host.update.track_preview";
/// The host answers `host.update.verified_preview`, offered only to a device
/// that names the same word in its `auth`.
pub const HOST_UPDATE_VERIFIED_PREVIEW_V1: &str = "host.update.verified_preview.v1";

/// Every word a bridge may put in `authenticated`'s `capabilities`: the
/// host capabilities. docs/protocol.md's table of them is checked against
/// this list, and the bridge builds its announcement from these constants.
pub const HOST_CAPABILITIES: &[&str] = &[
    OPEN_ITEMS,
    HELD_TASK_GET,
    OPEN_ITEM_DISMISS,
    QUESTION_CLOSE,
    SUGGESTED_REPLIES,
    USAGE,
    USAGE_SERIES,
    USAGE_COST,
    MESSAGE_BEGIN,
    VOICE_CONVERSATIONS,
    ARTEFACTS,
    AUDIT,
    HELD_TASK_DECISIONS,
    FEATURE_PROGRESS_GET,
    HELD_TASK_BOARD,
    HELD_TASK_ANSWER,
    APPROVAL_CLOSE,
    AGENT_FORGET,
    SANDBOXES,
    RUNTIME_UPDATE,
    HOST_UPDATE,
    HOST_UPDATE_TRACK_PREVIEW,
    HOST_UPDATE_VERIFIED_PREVIEW_V1,
    PAUSE,
    PAUSE_SUBSET,
    HELD_TASKS_SYNC_V1,
    HELD_TASK_ATTACHMENTS_V1,
];

/// Every capability a device's `auth` may name that a bridge acts on: the
/// device capabilities. Any other name is ignored.
pub const DEVICE_CAPABILITIES: &[Capability] = &[
    Capability::RuntimeApprovalScopes,
    Capability::TaskEvents,
    Capability::HeldTaskDecisions,
    Capability::Pause,
    Capability::PauseSubset,
    Capability::HeldTasksSyncV1,
    Capability::HeldTaskAttachmentsV1,
    Capability::HostUpdateVerifiedPreviewV1,
];

pub const FROM_DEVICE_TYPES: &[&str] = &[
    "held_tasks.status",
    "feature_progress.get",
    "question.close",
    "open_item.dismiss",
    "question.answer",
    "held_task.resume",
    HELD_TASK_ANSWER,
    "task.get",
    "held_task.get",
    HELD_TASK_BOARD,
    "agent.name.get",
    "agent.name.set",
    "routine.request",
    "model.request",
    "agent.avatar.get",
    "agent.avatar.set",
    "sandbox.policy.get",
    "sandbox.policy.preview",
    "sandbox.policy.apply",
    "auth",
    "pair.request",
    "approval.decide",
    APPROVAL_CLOSE,
    "agents",
    "agents.removed",
    AGENT_FORGET,
    "sandboxes",
    "runtimes",
    "sandbox.create",
    "runtime.install",
    "runtime.update.preview",
    RUNTIME_UPDATE,
    "runtime.update.status",
    "host.update.preview",
    HOST_UPDATE_TRACK_PREVIEW,
    "host.update.verified_preview",
    "host.update.confirm",
    "host.update.status",
    "pause",
    "resume",
    "audit",
    "usage.get",
    "conversation.new",
    "group.new",
    "group.stop",
    "message.send",
    MESSAGE_BEGIN,
    "message.part",
    "conversation.rename",
    "conversation.read",
    "conversation.archive",
    "conversation.delete",
    "attachment.get",
    ARTEFACTS,
    "artefact.get",
    "sync",
    "push.token",
    "device.forget",
    "ack",
    "error",
];

/// What the bridge sends a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ToDevice {
    #[serde(rename = "held_tasks.status")]
    HeldTaskStatus {
        of: MessageId,
        agent: String,
        availability: crate::feature_progress::Availability,
        #[serde(skip_serializing_if = "Option::is_none")]
        observed_at: Option<i64>,
        /// The last complete read exceeded the projection limit.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        truncated: bool,
        /// Independently negotiated with the source.
        episodes: bool,
        reminders: bool,
        answer_forms: Vec<crate::held_task::HoldAnswerForm>,
        /// Resume for snapshot cards. Absent on older bridges and defaults to unavailable.
        #[serde(default)]
        resume: bool,
    },
    #[serde(rename = "feature_progress")]
    FeatureProgress {
        of: MessageId,
        agent: String,
        availability: crate::feature_progress::Availability,
        #[serde(skip_serializing_if = "Option::is_none")]
        snapshot: Option<crate::feature_progress::Snapshot>,
    },
    #[serde(rename = "open_item.dismissed")]
    OpenItemDismissed {
        of: MessageId,
        kind: crate::open_items::OpenItemKind,
        item: String,
        #[serde(default)]
        agent: Option<String>,
        version: String,
    },
    #[serde(rename = "question.closed")]
    QuestionClosed { of: MessageId, question: QuestionId },
    #[serde(rename = "open_items")]
    OpenItems {
        revision: u64,
        reset: bool,
        complete: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        unavailable: bool,
        items: Vec<crate::open_items::OpenItem>,
    },
    #[serde(rename = "question")]
    Question {
        question: crate::question::QuestionInfo,
    },
    #[serde(rename = "question.result")]
    QuestionResult {
        of: MessageId,
        question: crate::question::QuestionInfo,
    },
    /// A held task's card, at sync and whenever it changes.
    #[serde(rename = "held_task")]
    HeldTask {
        held_task: crate::held_task::HeldTaskInfo,
    },
    /// Start of a connection-scoped held-task snapshot transaction
    /// (`held_tasks.sync.v1`), for an opted-in host person only.
    #[serde(rename = "held_tasks.sync.begin")]
    HeldTasksSyncBegin {
        sync_id: MessageId,
        scope_version: u32,
        states: Vec<crate::held_task::HeldTaskState>,
    },
    /// One card in an active `held_tasks.sync.v1` snapshot transaction, with
    /// contiguous zero-based `index`.
    #[serde(rename = "held_tasks.sync.item")]
    HeldTasksSyncItem {
        sync_id: MessageId,
        index: u32,
        held_task: crate::held_task::HeldTaskInfo,
    },
    /// End of a `held_tasks.sync.v1` snapshot transaction. `complete: true` is
    /// emitted only when every in-scope card was read, validated, size-checked,
    /// and queued in order on the same connection.
    #[serde(rename = "held_tasks.sync.end")]
    HeldTasksSyncEnd {
        sync_id: MessageId,
        scope_version: u32,
        states: Vec<crate::held_task::HeldTaskState>,
        count: u32,
        complete: bool,
    },
    /// The runtime resumed the task a `held_task.resume` named.
    #[serde(rename = "held_task.result")]
    HeldTaskResult {
        of: MessageId,
        held_task: crate::held_task::HeldTaskInfo,
    },
    /// A browser handoff, as a path on the paired bridge's HTTPS origin.
    #[serde(rename = "held_task.board.link")]
    HeldTaskBoardLink {
        of: MessageId,
        #[serde(deserialize_with = "board_link_path")]
        path: String,
    },
    #[serde(rename = "agent.name")]
    AgentName(crate::agent_name::AgentName),
    #[serde(rename = "routine.response")]
    RoutineResponse {
        agent: String,
        #[serde(flatten)]
        reply: crate::routine::RoutineReply,
    },
    #[serde(rename = "model.response")]
    ModelResponse {
        agent: String,
        #[serde(flatten)]
        reply: crate::model::ModelReply,
    },
    #[serde(rename = "agent.avatar")]
    AgentAvatar(crate::avatar::AgentAvatar),
    #[serde(rename = "sandbox.policy")]
    SandboxPolicy(crate::policy::PolicyState),
    #[serde(rename = "sandbox.policy.preview")]
    SandboxPolicyPreview(crate::policy::PolicyPreview),
    #[serde(rename = "approval")]
    Approval(crate::approval::Approval),
    /// The device is known and its signature holds: who it speaks for.
    #[serde(rename = "authenticated")]
    Authenticated {
        person: String,
        /// Host features; independent of any agent runtime's capabilities.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        capabilities: Vec<String>,
    },

    #[serde(rename = "audit.list")]
    AuditList {
        of: MessageId,
        entries: Vec<AuditEntryInfo>,
        next_before: Option<u64>,
    },
    /// The answer to `usage.get` `of`: each agent the person's conversations
    /// used since `since`, the hour that holds it, sorted by agent; at most
    /// [`crate::usage::MAX_REPORT_AGENTS`].
    #[serde(rename = "usage.report")]
    UsageReport {
        of: MessageId,
        since: u64,
        agents: Vec<crate::usage::AgentUsage>,
        /// Whether it counts the agents' calls outside app conversations
        /// too (routines, talks in the sandbox): for the host's person.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        outside: bool,
        /// The bucket asked for, and a series for each of the
        /// [`crate::usage::MAX_SERIES`] agents that used the most
        /// ([`crate::usage::MAX_SCOPED_SERIES`] for one sandbox).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bucket: Option<u32>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        series: Vec<crate::usage::UsageSeries>,
        /// Each sandbox's total, of the [`crate::usage::MAX_REPORT_SANDBOXES`]
        /// that used the most, by name: from a bridge that names
        /// [`USAGE_COST`].
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sandboxes: Vec<crate::usage::SandboxTotal>,
        /// For a window of one sandbox or agent with a bucket: its usage
        /// over time, every agent of it summed, each bucket with its cost.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sum: Vec<crate::usage::UsagePoint>,
    },
    #[serde(rename = "pair.accepted")]
    PairAccepted { device: String, push_key: String },
    #[serde(rename = "pair.refused")]
    PairRefused { reason: String },
    #[serde(rename = "agents.list")]
    AgentsList { agents: Vec<AgentInfo> },
    /// The agents the host confirmed removed, with no runtime identity or
    /// data left, that the person has a Home or a direct conversation
    /// with: `agent.forget` accepts each. Empty for anyone but the host's
    /// person.
    #[serde(rename = "agents.removed.list")]
    AgentsRemovedList {
        /// `<sandbox>/<agent>` each.
        agents: Vec<String>,
    },
    #[serde(rename = "sandboxes.list")]
    SandboxesList { sandboxes: Vec<SandboxInfo> },
    #[serde(rename = "runtimes.list")]
    RuntimesList { runtimes: Vec<RuntimeInfo> },
    #[serde(rename = "operation.progress")]
    OperationProgress {
        of: MessageId,
        operation: String,
        sandbox: String,
        message: String,
    },
    #[serde(rename = "sandbox.created")]
    SandboxCreated { of: MessageId, sandbox: String },
    #[serde(rename = "runtime.installed")]
    RuntimeInstalled {
        of: MessageId,
        sandbox: String,
        runtime: String,
        login: String,
        /// What the host adds to a successful install beyond the result
        /// itself: fixed text, naming no setting value and carrying nothing
        /// the installer printed. Present only when the settings a first
        /// install created no longer hold what enclos set, or could not be
        /// read; older devices ignore it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    /// What updating the sandbox's runtime would interrupt, as read now.
    #[serde(rename = "runtime.update.previewed")]
    RuntimeUpdatePreviewed(RuntimeUpdatePreviewed),
    /// Where a runtime update stands: sent to the device that asked, once
    /// the host took it, once it ended, and for each status asked.
    #[serde(rename = "runtime.update.state")]
    RuntimeUpdateState(RuntimeUpdateState),
    /// The update of itself the host would install, checked, and what it
    /// would interrupt. Nothing was changed.
    #[serde(rename = "host.update.previewed")]
    HostUpdatePreviewed(host_update_v1::Previewed),
    /// The same for the track a `host.update.track_preview` named. It cannot
    /// be confirmed.
    #[serde(rename = "host.update.track_previewed")]
    HostUpdateTrackPreviewed(host_update_v1::TrackPreviewed),
    /// The checked build a `host.update.verified_preview` asked for, with
    /// what the host verified of its archive.
    #[serde(rename = "host.update.verified_previewed")]
    HostUpdateVerifiedPreviewed(crate::host_update_verified::VerifiedPreviewed),
    /// The track asked about, the host's own unless the device named one,
    /// has no newer build.
    #[serde(rename = "host.update.up_to_date")]
    HostUpdateUpToDate(host_update_v1::UpToDate),
    /// The host showed no preview of an update of itself, and changed
    /// nothing.
    #[serde(rename = "host.update.preview_refused")]
    HostUpdatePreviewRefused {
        of: MessageId,
        #[serde(deserialize_with = "host_update_v1::string_enum")]
        reason: host_update_v1::Refusal,
    },
    #[serde(rename = "host.update.state")]
    HostUpdateState {
        of: MessageId,
        operation: MessageId,
        #[serde(deserialize_with = "host_update_v1::string_enum")]
        state: host_update_v1::State,
    },
    /// Canonical host pause state, sent to devices that declared `pause` at
    /// `sync` and after a pause/resume the bridge ran. Carries no `of`.
    #[serde(rename = "pause.state")]
    PauseState {
        paused: bool,
        partly: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        waiting: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<String>,
        revision: u64,
        sandboxes: Vec<PauseSandboxState>,
    },
    /// Correlated confirmation of this device's own `pause`/`resume`.
    #[serde(rename = "pause.result")]
    PauseResult {
        of: MessageId,
        paused: bool,
        partly: bool,
        revision: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sandboxes: Option<Vec<PauseSandboxOutcome>>,
    },
    /// A permanent deletion, repeated at sync even when there are no new messages.
    #[serde(rename = "conversation.deleted")]
    ConversationDeleted { conversation: ConversationId },
    /// One of the person's conversations: each at `sync`, before the
    /// messages, and again whenever its name, read position or archive state changes.
    #[serde(rename = "conversation")]
    Conversation(ConversationInfo),
    #[serde(rename = "message")]
    Message(ConversationMessage),
    /// What the agent's runtime heard in the spoken message `seq` (ADR
    /// 0085, proposed).
    #[serde(rename = "message.heard")]
    MessageHeard {
        conversation: ConversationId,
        seq: i64,
        text: String,
    },
    /// The spoken message this device sent as `of` (its `message.begin`
    /// or `message.send`) is stored as `seq` of `conversation` (ADR 0085,
    /// proposed): to that device alone, before the message's own copy,
    /// and again when it sends the same id again.
    #[serde(rename = "message.stored")]
    MessageStored {
        of: MessageId,
        conversation: ConversationId,
        seq: i64,
    },
    #[serde(rename = "typing")]
    Typing {
        conversation: ConversationId,
        on: bool,
    },
    /// A tool the agent starts or ends while it works: as on the plugin
    /// leg, live, not kept.
    #[serde(rename = "tool")]
    Tool(ToolStep),
    /// What a model call of an agent consumed, live, with its
    /// conversation's new total; the total is synced, the call is not.
    #[serde(rename = "usage")]
    Usage(crate::usage::UsageUpdate),
    /// The commands a person may type to an agent's runtime, whole, as its
    /// plugin listed them ([`commands_for_devices`]): after `agents.list`,
    /// and again when they change.
    /// Where a group's discussion is: at `sync` and whenever it changes.
    #[serde(rename = "group.state")]
    GroupState(GroupState),
    #[serde(rename = "commands")]
    Commands {
        /// `<sandbox>/<agent>`.
        agent: String,
        commands: Vec<Command>,
    },
    /// What an agent is doing, as this person may see it: after
    /// `agents.list` for each agent not idle, and whenever it changes.
    #[serde(rename = "agent.activity")]
    AgentActivity {
        /// `<sandbox>/<agent>`.
        agent: String,
        #[serde(flatten)]
        activity: crate::task::Activity,
    },
    /// One task, its `assignee` and `asked_by` as `<sandbox>/<agent>`: at
    /// `sync` and whenever it changes, to the host's person only.
    #[serde(rename = "task")]
    Task { task: crate::task::Task },
    /// A task the bridge no longer keeps.
    #[serde(rename = "task.removed")]
    TaskRemoved {
        /// The assignee, `<sandbox>/<agent>`.
        agent: String,
        /// Its id.
        task: String,
    },
    /// The answer to the device's `task.get` `of`: the task's detail as
    /// its runtime holds it now, kept by no one.
    #[serde(rename = "task.detail")]
    TaskDetail {
        of: MessageId,
        /// The assignee, `<sandbox>/<agent>`.
        agent: String,
        /// Its id.
        task: String,
        detail: crate::task_detail::TaskDetail,
    },
    /// Bytes of an attachment, from `offset`, at most [`ATTACHMENT_CHUNK`]:
    /// a Noise message holds 64 KiB, base64 included.
    #[serde(rename = "attachment.data")]
    AttachmentData {
        attachment: String,
        offset: u64,
        /// The whole attachment's size.
        size: u64,
        /// base64url.
        data: String,
    },
    /// The answer to `artefacts` `of`: the files in `sandbox`'s artefacts
    /// folder, newest first, in one or more frames that each fit a device
    /// message; `count` is the total number of eligible files.
    #[serde(rename = "artefacts.list")]
    ArtefactsList {
        of: MessageId,
        sandbox: String,
        count: u32,
        files: Vec<Artefact>,
    },
    /// Reserved for a later artefact fetch: no bridge sends it, and its
    /// fields are not a contract yet. Kept so the type stays readable.
    #[serde(rename = "artefact.data")]
    ArtefactData {
        of: MessageId,
        artefact: String,
        offset: u64,
        size: u64,
        sha256: String,
        data: String,
    },
    #[serde(rename = "synced")]
    Synced { seq: i64 },
    #[serde(rename = "ack")]
    Ack { of: MessageId },
    #[serde(rename = "error")]
    Error(ErrorBody),
}

/// The most bytes of an attachment one `attachment.data` carries: base64
/// makes 60,000 characters of them, inside a Noise message's 65,519.
pub const ATTACHMENT_CHUNK: usize = 45_000;

/// The ticket is in the fragment, so the browser's first HTTP request does
/// not send it in the URL. Accept only this path, never another origin.
fn board_link_path<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let path = String::deserialize(deserializer)?;
    if path
        .strip_prefix("/task-board/open#")
        .is_some_and(|ticket| {
            ticket.len() == 43
                && ticket
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
    {
        Ok(path)
    } else {
        Err(serde::de::Error::custom("invalid task board handoff path"))
    }
}

pub const TO_DEVICE_TYPES: &[&str] = &[
    "held_tasks.status",
    "feature_progress",
    "question.closed",
    "open_item.dismissed",
    "open_items",
    "question",
    "question.result",
    "held_task",
    "held_tasks.sync.begin",
    "held_tasks.sync.item",
    "held_tasks.sync.end",
    "held_task.result",
    "held_task.board.link",
    "agent.name",
    "routine.response",
    "model.response",
    "agent.avatar",
    "sandbox.policy",
    "sandbox.policy.preview",
    "approval",
    "authenticated",
    "audit.list",
    "usage.report",
    "pair.accepted",
    "pair.refused",
    "agents.list",
    "agents.removed.list",
    "sandboxes.list",
    "runtimes.list",
    "operation.progress",
    "sandbox.created",
    "runtime.installed",
    "runtime.update.previewed",
    "runtime.update.state",
    "host.update.previewed",
    "host.update.track_previewed",
    "host.update.verified_previewed",
    "host.update.up_to_date",
    "host.update.preview_refused",
    "host.update.state",
    "pause.state",
    "pause.result",
    "conversation",
    "conversation.deleted",
    "message",
    "message.heard",
    "message.stored",
    "typing",
    "tool",
    "usage",
    "commands",
    "agent.activity",
    "task",
    "task.removed",
    "task.detail",
    "group.state",
    "attachment.data",
    "artefacts.list",
    "artefact.data",
    "synced",
    "ack",
    "error",
];

/// The longest command name passed on, as Telegram and Discord allow.
pub const MAX_COMMAND_NAME: usize = 32;
/// The longest description passed on, in characters: a line on a phone.
pub const MAX_COMMAND_DESCRIPTION: usize = 120;
/// The longest `args` passed on, in characters.
pub const MAX_COMMAND_ARGS: usize = 60;
/// The most bytes the commands of one `commands` take: the rest of the
/// message, and the Noise tag, fit in a Noise message's 65,519.
pub const COMMANDS_BUDGET: usize = 60_000;

/// A plugin's commands as a device gets them: each name once (lower case
/// letters, digits, `_` and `-`, at most [`MAX_COMMAND_NAME`]; others are
/// left out), each text on one line, without hidden characters
/// ([`crate::visible`]) and cut to its limit, in the plugin's order until
/// they fill [`COMMANDS_BUDGET`].
pub fn commands_for_devices(commands: Vec<Command>) -> Vec<Command> {
    fn words(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }
    // A bidirectional override or a zero-width character would make the
    // text beside a command read as something else than what was sent.
    fn line(text: &str, limit: usize) -> String {
        let shown = words(&crate::visible::stripped(&words(text), false));
        let cut: String = shown.chars().take(limit).collect();
        // A cut may leave a joiner at the end, where it is hidden.
        crate::visible::stripped(cut.trim_end(), false)
    }
    let mut seen = std::collections::HashSet::new();
    let mut used = 0;
    let mut kept = Vec::new();
    for c in commands {
        let name = c.name.trim_start_matches('/');
        let valid = !name.is_empty()
            && name.len() <= MAX_COMMAND_NAME
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        if !valid || !seen.insert(name.to_owned()) {
            continue;
        }
        let command = Command {
            name: name.to_owned(),
            description: line(&c.description, MAX_COMMAND_DESCRIPTION),
            args: c
                .args
                .map(|a| line(&a, MAX_COMMAND_ARGS))
                .filter(|a| !a.is_empty()),
        };
        // Its JSON and the comma before the next.
        let size = serde_json::to_vec(&command).map_or(usize::MAX, |b| b.len() + 1);
        if used + size > COMMANDS_BUDGET {
            break;
        }
        used += size;
        kept.push(command);
    }
    kept
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushToken {
    pub kind: String,
    pub token: String,
}

/// A state-changing host command, for the audit view shown to the host's person. Times are Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntryInfo {
    pub seq: u64,
    pub time: i64,
    pub user: String,
    pub host: String,
    pub command: String,
    pub target: Option<String>,
    /// `ok`, `failed`, or `unfinished` when no outcome was recorded.
    pub result: String,
    pub message: Option<String>,
    pub finished: Option<i64>,
}

/// An agent a person may reach.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    /// Shared presentation only: never the routing address in `agent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default)]
    pub name_revision: u64,
    /// Always sent by new hosts; its presence advertises shared-name support.
    #[serde(default)]
    pub can_edit_name: bool,
    #[serde(
        default,
        skip_serializing_if = "crate::avatar::AvatarMetadata::is_default"
    )]
    pub avatar: crate::avatar::AvatarMetadata,
    #[serde(default)]
    pub can_edit_avatar: bool,
    /// Whether this person may manage the agent's routines: the host's
    /// person only. Absent (an older host) means no.
    #[serde(default)]
    pub can_manage_routines: bool,
    /// Whether this person may change the agent's model (`model.request`):
    /// the host's person only. Absent (an older host) means no.
    #[serde(default)]
    pub can_manage_model: bool,
    /// `<sandbox>/<agent>`.
    pub agent: String,
    pub runtime: String,
    pub capabilities: Vec<Capability>,
    pub abilities: Vec<String>,
}

/// A conversation: its agent, its name when it has one, and how far the
/// person read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationInfo {
    pub conversation: ConversationId,
    /// `<sandbox>/<agent>`.
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Who named it: `agent` (its runtime), or `person`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub titled_by: Option<String>,
    /// The `seq` of the last message the person read, on any of their
    /// devices; none before they read any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<i64>,
    /// Hidden from active lists until the person explicitly unarchives it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub archived: bool,
    /// Orders this conversation's metadata independently of message `seq`.
    #[serde(default, skip_serializing_if = "revision_is_zero")]
    pub revision: u64,
    /// The agent's Home: where what has no conversation of its own goes
    /// (routines, the runtime's notices). Shown first when active, even empty.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub home: bool,
    /// A group's members, `<sandbox>/<agent>` each, in its order; none for
    /// a conversation with one agent. A group's `agent` is its sandbox.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
    /// What the conversation used, as the bridge summed its agents'
    /// reports; none before the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<crate::usage::UsageTotal>,
}

fn revision_is_zero(revision: &u64) -> bool {
    *revision == 0
}

/// Where a group's discussion is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupState {
    pub conversation: ConversationId,
    /// `working`, `settled`, `bounded`, `stopped` or `failed`.
    pub state: String,
    /// The round running, from 0, and how many a discussion may have.
    pub round: u32,
    pub max_rounds: u32,
    /// Each member and its turn in this discussion.
    pub members: Vec<MemberTurn>,
    /// Why it ended, when it did not settle (`max_rounds`, `max_replies`,
    /// a turn's error).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// A member of a group and its turn: `queued`, `working`, `replied`,
/// `passed`, `failed`, `cancelled`, or none yet in this discussion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberTurn {
    /// `<sandbox>/<agent>`.
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<String>,
}

/// A sandbox on the owner's host, including one with no runtime or app channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxInfo {
    pub sandbox: String,
    pub runtime: Option<String>,
    pub state: String,
    /// The version of its runtime installed, when the host knows it (ADR
    /// 0074, proposed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_version: Option<String>,
    /// Its runtime's latest release, when the host has one kept, however
    /// old: none when it has none, its lookups failed, or they are off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_release: Option<RuntimeRelease>,
    /// Whether `runtime_release` is newer than `runtime_version`: none
    /// when the host cannot tell, such as when it does not know either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_outdated: Option<bool>,
}

/// A runtime's latest release: the one its installer installs by default
/// (ADR 0074, proposed). The same for every sandbox of that runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeRelease {
    pub version: String,
    /// Whether this host's enclos was checked with it.
    pub checked: bool,
}

/// The v1 wire shapes of a host update.
pub mod host_update_v1 {
    use super::*;

    /// The body of `host.update.preview`: nothing. Unlike other messages, it
    /// is refused with any field, so that a device cannot name a track,
    /// target or source and believe the host took it.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct PreviewRequest {}

    /// The body of `host.update.track_preview`: the track, and nothing else.
    /// A device names no version, build, digest, source or impact.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct TrackPreviewRequest {
        #[serde(deserialize_with = "string_enum")]
        pub track: Track,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Confirm {
        pub preview: Preview,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Status {
        pub operation: MessageId,
    }

    /// Opaque wire value only. Parsing says nothing about validity on a host.
    #[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(try_from = "String")]
    pub struct Preview(String);

    impl std::fmt::Debug for Preview {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Preview([redacted])")
        }
    }

    impl TryFrom<String> for Preview {
        type Error = &'static str;

        fn try_from(value: String) -> Result<Self, Self::Error> {
            if value.len() > 256 || value.trim().is_empty() || value.chars().any(char::is_control) {
                return Err("invalid host update preview");
            }
            Ok(Self(value))
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "type", deny_unknown_fields)]
    pub enum Request {
        #[serde(rename = "host.update.preview")]
        Preview {},
        #[serde(rename = "host.update.track_preview")]
        TrackPreview {
            #[serde(deserialize_with = "string_enum")]
            track: Track,
        },
        #[serde(rename = "host.update.confirm")]
        Confirm { preview: Preview },
        #[serde(rename = "host.update.status")]
        Status { operation: MessageId },
    }

    /// The update track a host follows (ADR 0092, proposed).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum Track {
        Release,
        Dev,
    }

    /// The body of `host.update.previewed`: the one build the host checked,
    /// and what installing it would interrupt, as read then.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Previewed {
        /// The `host.update.preview` answered.
        pub of: MessageId,
        /// Names this preview on the host: for this device alone, once.
        pub preview: Preview,
        /// For how many seconds the host keeps it.
        pub expires_in: u64,
        #[serde(deserialize_with = "string_enum")]
        pub track: Track,
        /// The tag the build is published under.
        pub tag: String,
        /// The build numbers of the enclos that runs and of the one offered.
        pub installed: u32,
        pub offered: u32,
        pub interrupts: Interrupts,
    }

    /// The body of `host.update.track_previewed`: the newest build of the
    /// track the device named, as the host checked it then. It holds no
    /// [`Preview`], so nothing can confirm it.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct TrackPreviewed {
        /// The `host.update.track_preview` answered.
        pub of: MessageId,
        /// The track asked for, and the one the build was checked against.
        /// It is not necessarily the one the host follows.
        #[serde(deserialize_with = "string_enum")]
        pub track: Track,
        /// The tag the build is published under.
        pub tag: String,
        /// The build numbers of the enclos that runs and of the one checked.
        pub installed: u32,
        pub offered: u32,
        pub interrupts: Interrupts,
    }

    /// What an update would stop, and start again.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Interrupts {
        /// Whether the bridge's own service is among it: each device loses
        /// its connection.
        pub bridge: bool,
        /// Only the sandboxes with a service that runs.
        pub sandboxes: Vec<InterruptedSandbox>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct InterruptedSandbox {
        pub sandbox: String,
        /// How many of its services run.
        pub services: u32,
        /// How many of its agents reported work in progress: none when the
        /// host cannot tell, which is not zero.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub activity: Option<u64>,
    }

    /// The body of `host.update.up_to_date`: the newest build of the track is
    /// not newer than the enclos that runs.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct UpToDate {
        /// The `host.update.preview` or `host.update.track_preview` answered.
        pub of: MessageId,
        #[serde(deserialize_with = "string_enum")]
        pub track: Track,
        /// The build number of the enclos that runs.
        pub installed: u32,
        /// The tag of the track's newest build.
        pub newest: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "type", deny_unknown_fields)]
    pub enum Response {
        #[serde(rename = "host.update.previewed")]
        Previewed(Previewed),
        #[serde(rename = "host.update.track_previewed")]
        TrackPreviewed(TrackPreviewed),
        #[serde(rename = "host.update.up_to_date")]
        UpToDate(UpToDate),
        #[serde(rename = "host.update.preview_refused")]
        PreviewRefused {
            of: MessageId,
            #[serde(deserialize_with = "string_enum")]
            reason: Refusal,
        },
        #[serde(rename = "host.update.state")]
        State {
            of: MessageId,
            operation: MessageId,
            #[serde(deserialize_with = "string_enum")]
            state: State,
        },
    }

    /// Why no preview was shown. None says that the host is up to date.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum Refusal {
        /// This host cannot show a preview. It says nothing of whether an
        /// update exists.
        Unsupported,
        /// The one who asks is not the host's person, or the device is no
        /// longer paired with the same keys.
        NotAllowed,
        /// Whether they may ask could not be read, so they may not.
        AuthorityUnavailable,
        /// The host is preparing another preview.
        Busy,
        /// The enclos that runs was not built by enclos's own workflows, so
        /// it is offered no update.
        UnmarkedBuild,
        /// The track the host follows could not be read. None is assumed.
        SelectionUnavailable,
        /// The track was changed while the preview was prepared.
        SelectionChanged,
        /// Where builds are published could not be reached, did not answer
        /// in time or limits how often it is asked.
        SourceUnavailable,
        /// Nothing is published on the track asked about.
        NothingPublished,
        /// What is published is incomplete, malformed or contradicts itself.
        PublicationInvalid,
        /// The build failed a check: its provenance, its archive or its
        /// platform.
        BuildRefused,
        /// What the update would interrupt could not be read.
        ImpactUnavailable,
        /// Host configuration prevents looking up a build.
        HostNotReady,
        /// The host failed.
        Internal,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum State {
        Updated,
        Restored,
        Failed,
        Unknown,
    }

    // Serde also accepts object-shaped unit variants. Only strings are on the wire.
    pub(crate) fn string_enum<'de, D, T>(deserializer: D) -> Result<T, D::Error>
    where
        D: serde::Deserializer<'de>,
        T: serde::de::DeserializeOwned,
    {
        use serde::de::IntoDeserializer;
        T::deserialize(String::deserialize(deserializer)?.into_deserializer())
    }

    pub fn decode_request(bytes: &[u8]) -> Result<Envelope<Request>, DecodeError> {
        decode_v1(bytes, 4096)
    }

    /// Bounded as any device message is: a preview lists sandboxes.
    pub fn decode_response(bytes: &[u8]) -> Result<Envelope<Response>, DecodeError> {
        decode_v1(bytes, MAX_NOISE_MESSAGE)
    }

    fn decode_v1<B: serde::de::DeserializeOwned>(
        bytes: &[u8],
        limit: usize,
    ) -> Result<Envelope<B>, DecodeError> {
        if bytes.len() > limit {
            return Err(DecodeError::Bad {
                id: None,
                reason: format!("host update message exceeds {limit} bytes"),
            });
        }
        // Inspect only the standard envelope fields first, matching the shared
        // decoder's version/unknown-type behavior. The final direct parse below
        // still rejects duplicates that a generic JSON Value would collapse.
        let value: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|error| DecodeError::NotJson(error.to_string()))?;
        let object = value
            .as_object()
            .ok_or_else(|| DecodeError::NotJson("not an object".to_owned()))?;
        let id = object
            .get("id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        match object.get("v").and_then(serde_json::Value::as_u64) {
            Some(1) => {}
            Some(v) => return Err(DecodeError::Version { id, v }),
            None => {
                return Err(DecodeError::Bad {
                    id,
                    reason: "no version".to_owned(),
                });
            }
        }
        let Some(kind) = object.get("type").and_then(serde_json::Value::as_str) else {
            return Err(DecodeError::Bad {
                id,
                reason: "no type".to_owned(),
            });
        };
        let known = matches!(
            kind,
            "host.update.preview"
                | "host.update.confirm"
                | "host.update.status"
                | "host.update.track_preview"
                | "host.update.previewed"
                | "host.update.track_previewed"
                | "host.update.up_to_date"
                | "host.update.preview_refused"
                | "host.update.state"
        );
        if !known {
            return Err(DecodeError::UnknownType {
                id,
                kind: kind.to_owned(),
            });
        }
        serde_json::from_slice(bytes).map_err(|error| DecodeError::Bad {
            id,
            reason: error.to_string(),
        })
    }
}

/// The body of `runtime.update.previewed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeUpdatePreviewed {
    /// The `runtime.update.preview` answered.
    pub of: MessageId,
    pub sandbox: String,
    /// What `runtime.update` confirms: opaque, for this device alone, and
    /// good for a few minutes and one update.
    pub preview: String,
    pub runtime: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_release: Option<RuntimeRelease>,
    /// How many of the sandbox's agents reported work in progress: none
    /// when the host cannot tell, which is not zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<u64>,
    /// Destinations the runtime uses that the sandbox's policy does not
    /// allow, so the updater may fail.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_missing: Vec<String>,
}

/// The body of `runtime.update.state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeUpdateState {
    /// The message answered: the `runtime.update`, or the
    /// `runtime.update.status` that asked.
    pub of: MessageId,
    /// The `runtime.update` message that started it.
    pub operation: MessageId,
    pub sandbox: String,
    #[serde(flatten)]
    pub progress: RuntimeUpdateProgress,
}

/// Where a runtime update stands, each part as the host observed it: an
/// updater that succeeded says nothing of the version, the services or the
/// audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeUpdateProgress {
    pub state: UpdateState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<UpdateReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_before: Option<String>,
    /// The version read after the update: none when it was not read or
    /// could not be.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<UpdateServices>,
    /// Whether the host's audit log holds this update's end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_recorded: Option<bool>,
}

impl RuntimeUpdateProgress {
    /// `state`, and nothing observed beyond it.
    pub fn only(state: UpdateState, reason: Option<UpdateReason>) -> Self {
        Self {
            state,
            reason,
            version_before: None,
            version_after: None,
            services: None,
            audit_recorded: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    /// The host took the update, which has not ended.
    Running,
    /// The updater succeeded.
    Finished,
    Failed,
    /// A `sandbox stop` on the host cancelled it.
    Cancelled,
    /// Not started, with nothing changed: `reason` says why.
    Refused,
    /// The host cannot say. The update may have run, or still run.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateReason {
    /// The sandbox is no longer as the preview showed it.
    PreviewChanged,
    /// The bridge no longer holds the preview.
    PreviewExpired,
    /// The host could not start it, with nothing changed.
    NotStarted,
    UpdaterFailed,
    /// The updater was stopped at the host's time limit.
    TimedOut,
    /// The update ended early on the host, whose log says why.
    NotCompleted,
    #[serde(other)]
    Unknown,
}

/// The sandbox's services after an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateServices {
    /// The host's service manager was seen to keep each running for a few
    /// seconds, which does not say that the runtime answers.
    Running,
    /// A pause in force keeps the runtime's services down.
    Paused,
    /// The sandbox has none installed now.
    None,
    #[serde(other)]
    Unknown,
}

/// A runtime this host can install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeInfo {
    pub runtime: String,
    pub name: String,
    pub description: String,
}

/// Closed five-word reason why a sandbox in `pause.state.sandboxes[]` is not
/// paused. An unknown value on read is refused, never defaulted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseWhy {
    NotCovered,
    Released,
    NothingToPause,
    WouldNotStop,
    WouldNotStart,
}

/// Closed seven-word per-sandbox outcome in `pause.result.sandboxes[]`. An
/// unknown value on read is refused, never defaulted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseOutcome {
    Paused,
    Resumed,
    NothingToPause,
    NothingToResume,
    WouldNotStop,
    WouldNotStart,
    LeftAsItWas,
}

/// One sandbox's presented pause state in `pause.state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PauseSandboxState {
    pub sandbox: String,
    pub paused: bool,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<PauseWhy>,
}

/// One named sandbox's outcome in `pause.result`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PauseSandboxOutcome {
    pub sandbox: String,
    pub outcome: PauseOutcome,
}

/// One message of a conversation, sent or received alike.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationMessage {
    #[serde(
        default,
        deserialize_with = "crate::suggested_replies::deserialize",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub suggested_replies: Vec<String>,
    pub conversation: ConversationId,
    pub agent: String,
    /// `agent`, or the person who wrote it.
    pub from: String,
    pub text: String,
    /// `message` for a person's; `reply` or `notify` for the agent's;
    /// `status` for its runtime about itself; `question` for a question's
    /// readable text; `task_event` for its runtime about one of its tasks.
    pub kind: String,
    /// Seconds since the Unix epoch.
    pub time: i64,
    pub seq: i64,
    /// Metadata arrives in a separate `question` frame before this message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub question: Option<QuestionId>,
    /// The held task this message is about, a card of the same agent:
    /// metadata arrives in a separate `held_task` frame before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_task: Option<HeldTaskId>,
    /// With `kind: task_event`, the task and what happened to it: only to a
    /// device whose `auth` names `task_events`; another gets the message as
    /// `notify`, its text alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_event: Option<crate::task_event::TaskEvent>,
    /// With `kind: notify`, the routine whose result it is, as its runtime
    /// named it then; none for anything else the agent sent on its own.
    #[serde(
        default,
        deserialize_with = "crate::routine::lenient_ref",
        skip_serializing_if = "Option::is_none"
    )]
    pub routine: Option<crate::routine::RoutineRef>,
    /// Its files, which the device fetches with `attachment.get`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    /// Part of a spoken turn (ADR 0085, proposed): a person's, whose
    /// attachment is the voice clip, or the agent's, whose attachment is
    /// the reply said aloud.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub spoken: bool,
    /// What the agent's runtime heard in a person's spoken message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heard: Option<String>,
    /// The voice conversation it is part of: a spoken turn, or what the
    /// agent answered to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice: Option<crate::voice::VoiceConversation>,
}

/// The most characters of what a runtime heard in a voice clip
/// (`message.heard`).
pub const MAX_HEARD_CHARS: usize = 4_000;

/// A file of a message, as a device sees it before fetching it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    /// The bridge's id for it.
    pub id: String,
    pub mime: String,
    pub name: String,
    pub size: u64,
}

/// A file in a sandbox's artefacts folder, as `artefacts.list` shows it
/// (ADR 0078).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artefact {
    /// The bridge's id for the file's name.
    pub id: String,
    pub name: String,
    pub mime: String,
    pub size: u64,
    /// Seconds since the Unix epoch.
    pub arrived: u64,
}

/// The most a message on the device leg may be, as it is sealed: its JSON
/// and the line break after it. A Noise transport message holds 65,535
/// bytes, its 16-byte tag included, and the protocol does not fragment.
pub const MAX_DEVICE_MESSAGE: usize = MAX_NOISE_MESSAGE - 16;

/// Room for any id and `seq`, beyond those the envelope is measured with.
const ID_AND_SEQ_ROOM: usize = MAX_ID_BYTES + 20;

/// `message`'s text in pieces, cut at character boundaries, each of which
/// fits on the device leg as the text of a `message` like this one,
/// whatever its id and `seq`: the bridge sends an agent's long text as
/// consecutive messages. One piece when it fits already.
pub fn split_text(message: &ConversationMessage) -> Vec<String> {
    let empty = ConversationMessage {
        text: String::new(),
        seq: 0,
        ..message.clone()
    };
    let id = MessageId::new("m").expect("a valid id");
    let around = encode_line(&Envelope::new(id, ToDevice::Message(empty))).len();
    let room = MAX_DEVICE_MESSAGE.saturating_sub(around + ID_AND_SEQ_ROOM);
    let escaped = |text: &str| serde_json::to_string(text).map_or(0, |json| json.len() - 2);
    if escaped(&message.text) <= room {
        return vec![message.text.clone()];
    }
    let mut pieces = Vec::new();
    let mut piece = String::new();
    let mut size = 0;
    let mut buffer = [0u8; 4];
    for character in message.text.chars() {
        let length = escaped(character.encode_utf8(&mut buffer));
        if size + length > room && !piece.is_empty() {
            pieces.push(std::mem::take(&mut piece));
            size = 0;
        }
        piece.push(character);
        size += length;
    }
    pieces.push(piece);
    pieces
}

pub fn decode_from_device(bytes: &[u8]) -> Result<Envelope<FromDevice>, DecodeError> {
    let message = decode(bytes, FROM_DEVICE_TYPES)?;
    if matches!(
        message.body,
        FromDevice::HostUpdatePreview(_)
            | FromDevice::HostUpdateTrackPreview(_)
            | FromDevice::HostUpdateConfirm(_)
            | FromDevice::HostUpdateStatus(_)
    ) {
        // The shared decoder goes through Value, which collapses duplicate fields.
        host_update_v1::decode_request(bytes)?;
    }
    if matches!(message.body, FromDevice::HostUpdateVerifiedPreview(_)) {
        crate::host_update_verified::recheck_request(bytes)?;
    }
    Ok(message)
}

pub fn decode_to_device(bytes: &[u8]) -> Result<Envelope<ToDevice>, DecodeError> {
    let message = decode(bytes, TO_DEVICE_TYPES)?;
    if matches!(message.body, ToDevice::HostUpdateVerifiedPreviewed(_)) {
        crate::host_update_verified::recheck_answer(bytes)?;
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_update_v1_device_dispatch() {
        use host_update_v1::*;
        for (fixture, dispatched) in [
            (
                r#"{"v":1,"id":"req-1","type":"host.update.preview"}"#,
                Some(FromDevice::HostUpdatePreview(PreviewRequest {})),
            ),
            (
                r#"{"v":1,"id":"op-1","type":"host.update.confirm","preview":"opaque"}"#,
                Some(FromDevice::HostUpdateConfirm(Confirm {
                    preview: Preview::try_from("opaque".to_owned()).unwrap(),
                })),
            ),
            (
                r#"{"v":1,"id":"req-2","type":"host.update.status","operation":"op-1"}"#,
                Some(FromDevice::HostUpdateStatus(Status {
                    operation: MessageId::new("op-1").unwrap(),
                })),
            ),
        ] {
            let bytes = fixture.as_bytes();
            let line = format!("{fixture}\n");
            let request = decode_request(bytes).unwrap();
            assert_eq!(encode_line(&request), line.as_bytes());
            assert!(decode_response(bytes).is_err());
            match (decode_from_device(bytes), dispatched) {
                (Ok(message), Some(body)) => {
                    assert_eq!(encode_line(&message), line.as_bytes());
                    assert_eq!(message.body, body);
                }
                (Err(DecodeError::UnknownType { .. }), None) => {}
                (read, _) => panic!("{fixture}: {read:?}"),
            }
        }
        let refused = |reason| {
            Some(ToDevice::HostUpdatePreviewRefused {
                of: MessageId::new("req-1").unwrap(),
                reason,
            })
        };
        let previewed = |activity| {
            Some(ToDevice::HostUpdatePreviewed(Previewed {
                of: MessageId::new("req-1").unwrap(),
                preview: Preview::try_from("opaque".to_owned()).unwrap(),
                expires_in: 300,
                track: Track::Dev,
                tag: "dev-9".into(),
                installed: 7,
                offered: 9,
                interrupts: Interrupts {
                    bridge: true,
                    sandboxes: vec![InterruptedSandbox {
                        sandbox: "home".into(),
                        services: 3,
                        activity,
                    }],
                },
            }))
        };
        for (fixture, dispatched) in [
            (
                r#"{"v":1,"id":"reply-1","type":"host.update.previewed","of":"req-1","preview":"opaque","expires_in":300,"track":"dev","tag":"dev-9","installed":7,"offered":9,"interrupts":{"bridge":true,"sandboxes":[{"sandbox":"home","services":3,"activity":0}]}}"#,
                previewed(Some(0)),
            ),
            // Not told is not zero.
            (
                r#"{"v":1,"id":"reply-1","type":"host.update.previewed","of":"req-1","preview":"opaque","expires_in":300,"track":"dev","tag":"dev-9","installed":7,"offered":9,"interrupts":{"bridge":true,"sandboxes":[{"sandbox":"home","services":3}]}}"#,
                previewed(None),
            ),
            (
                r#"{"v":1,"id":"reply-1","type":"host.update.up_to_date","of":"req-1","track":"release","installed":7,"newest":"v0.7.0"}"#,
                Some(ToDevice::HostUpdateUpToDate(UpToDate {
                    of: MessageId::new("req-1").unwrap(),
                    track: Track::Release,
                    installed: 7,
                    newest: "v0.7.0".into(),
                })),
            ),
            (
                r#"{"v":1,"id":"reply-1","type":"host.update.preview_refused","of":"req-1","reason":"source_unavailable"}"#,
                refused(Refusal::SourceUnavailable),
            ),
            (
                r#"{"v":1,"id":"reply-1","type":"host.update.preview_refused","of":"req-1","reason":"unsupported"}"#,
                refused(Refusal::Unsupported),
            ),
            (
                r#"{"v":1,"id":"reply-1","type":"host.update.preview_refused","of":"req-1","reason":"not_allowed"}"#,
                refused(Refusal::NotAllowed),
            ),
            (
                r#"{"v":1,"id":"reply-1","type":"host.update.preview_refused","of":"req-1","reason":"authority_unavailable"}"#,
                refused(Refusal::AuthorityUnavailable),
            ),
            (
                r#"{"v":1,"id":"reply-2","type":"host.update.state","of":"op-1","operation":"op-1","state":"unknown"}"#,
                Some(ToDevice::HostUpdateState {
                    of: MessageId::new("op-1").unwrap(),
                    operation: MessageId::new("op-1").unwrap(),
                    state: State::Unknown,
                }),
            ),
            (
                r#"{"v":1,"id":"reply-3","type":"host.update.state","of":"req-2","operation":"op-1","state":"unknown"}"#,
                Some(ToDevice::HostUpdateState {
                    of: MessageId::new("req-2").unwrap(),
                    operation: MessageId::new("op-1").unwrap(),
                    state: State::Unknown,
                }),
            ),
        ] {
            let bytes = fixture.as_bytes();
            let line = format!("{fixture}\n");
            let response = decode_response(bytes).unwrap();
            assert_eq!(encode_line(&response), line.as_bytes());
            assert!(decode_request(bytes).is_err());
            match (decode_to_device(bytes), dispatched) {
                (Ok(message), Some(body)) => {
                    assert_eq!(encode_line(&message), line.as_bytes());
                    assert_eq!(message.body, body);
                }
                (Err(DecodeError::UnknownType { .. }), None) => {}
                (read, _) => panic!("{fixture}: {read:?}"),
            }
        }
        // A preview without what it would do is none, nor is one without
        // what it would interrupt.
        for part in [
            "",
            r#","expires_in":300,"track":"dev","tag":"dev-9","installed":7,"offered":9"#,
        ] {
            let fixture = format!(
                r#"{{"v":1,"id":"r","type":"host.update.previewed","of":"req-1","preview":"p"{part}}}"#
            );
            assert!(matches!(
                decode_to_device(fixture.as_bytes()),
                Err(DecodeError::Bad { .. })
            ));
        }
    }

    #[test]
    fn a_dispatched_host_update_preview_carries_no_field_of_the_devices() {
        for field in [
            r#""track":"dev""#,
            r#""target":"v9.9.9""#,
            r#""source":"https://example.com""#,
            r#""path":"/tmp/enclos""#,
            r#""digest":"ab""#,
            r#""host":"mine""#,
            r#""impact":[]"#,
        ] {
            let request = format!(r#"{{"v":1,"id":"r","type":"host.update.preview",{field}}}"#);
            assert!(
                matches!(
                    decode_from_device(request.as_bytes()),
                    Err(DecodeError::Bad { id: Some(id), .. }) if id == "r"
                ),
                "{field}"
            );
        }
        for reason in [r#"{"unsupported":null}"#, r#""ready""#, "null"] {
            let refusal = format!(
                r#"{{"v":1,"id":"r","type":"host.update.preview_refused","of":"q","reason":{reason}}}"#
            );
            assert!(decode_to_device(refusal.as_bytes()).is_err(), "{reason}");
        }
    }

    #[test]
    fn host_update_track_preview_names_a_track_and_no_other_fact() {
        use host_update_v1::*;
        for (word, track) in [("release", Track::Release), ("dev", Track::Dev)] {
            let fixture = format!(
                r#"{{"v":1,"id":"req-1","type":"host.update.track_preview","track":"{word}"}}"#
            );
            let line = format!("{fixture}\n");
            let request = decode_request(fixture.as_bytes()).unwrap();
            assert_eq!(request.body, Request::TrackPreview { track });
            assert_eq!(encode_line(&request), line.as_bytes());
            let message = decode_from_device(fixture.as_bytes()).unwrap();
            assert_eq!(
                message.body,
                FromDevice::HostUpdateTrackPreview(TrackPreviewRequest { track })
            );
            assert_eq!(encode_line(&message), line.as_bytes());

            let fixture = format!(
                r#"{{"v":1,"id":"reply-1","type":"host.update.track_previewed","of":"req-1","track":"{word}","tag":"dev-9","installed":7,"offered":9,"interrupts":{{"bridge":true,"sandboxes":[]}}}}"#
            );
            let line = format!("{fixture}\n");
            let body = TrackPreviewed {
                of: MessageId::new("req-1").unwrap(),
                track,
                tag: "dev-9".into(),
                installed: 7,
                offered: 9,
                interrupts: Interrupts {
                    bridge: true,
                    sandboxes: vec![],
                },
            };
            let response = decode_response(fixture.as_bytes()).unwrap();
            assert_eq!(response.body, Response::TrackPreviewed(body.clone()));
            assert_eq!(encode_line(&response), line.as_bytes());
            let message = decode_to_device(fixture.as_bytes()).unwrap();
            assert_eq!(message.body, ToDevice::HostUpdateTrackPreviewed(body));
            assert_eq!(encode_line(&message), line.as_bytes());
            // Without the track, or any fact, it is no answer.
            for field in [
                format!(r#""track":"{word}","#),
                r#""tag":"dev-9","#.into(),
                r#""installed":7,"#.into(),
                r#""offered":9,"#.into(),
            ] {
                let without = fixture.replace(&field, "");
                assert_ne!(without, fixture);
                assert!(decode_to_device(without.as_bytes()).is_err(), "{field}");
            }
        }
        for fields in [
            "",
            r#","track":null"#,
            r#","track":"Dev""#,
            r#","track":"nightly""#,
            r#","track":{"dev":null}"#,
            r#","track":["dev"]"#,
            r#","track":"dev","track":"release""#,
            r#","track":"dev","tag":"dev-9""#,
            r#","track":"dev","offered":9"#,
            r#","track":"dev","digest":"ab""#,
            r#","track":"dev","source":"https://example.com""#,
            r#","track":"dev","interrupts":{"bridge":false,"sandboxes":[]}"#,
            r#","track":"dev","preview":"opaque""#,
        ] {
            let request =
                format!(r#"{{"v":1,"id":"r","type":"host.update.track_preview"{fields}}}"#);
            assert!(
                matches!(
                    decode_from_device(request.as_bytes()),
                    Err(DecodeError::Bad { id: Some(id), .. }) if id == "r"
                ),
                "{fields}"
            );
        }
        // A confirmation still names a preview alone, never a track.
        assert!(
            decode_from_device(
                br#"{"v":1,"id":"r","type":"host.update.confirm","preview":"p","track":"dev"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn host_update_v1_dispatch_rejects_duplicate_preview() {
        assert!(
            decode_from_device(
                br#"{"v":1,"id":"r","type":"host.update.confirm","preview":"a","preview":"b"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn host_update_v1_rejects_malformed_or_unsupported_fields() {
        use host_update_v1::*;
        for fixture in [
            r#"{"v":2,"id":"r","type":"host.update.preview"}"#,
            r#"{"v":2,"id":"r","type":"host.update.preview","track":"dev"}"#,
            r#"{"v":1,"id":"r","type":0}"#,
            r#"{"v":1,"id":"r","type":"host.update.preview","track":"dev"}"#,
            r#"{"v":1,"id":"r","type":"runtime.update.preview","sandbox":"lab"}"#,
            r#"{"v":1,"id":"r","type":"host.update.confirm"}"#,
            r#"{"v":1,"id":"r","type":"host.update.confirm","preview":"a","preview":"b"}"#,
            r#"{"v":1,"id":"r","type":"host.update.status","operation":""}"#,
            r#"{"v":1,"id":"r","type":"host.update.status","operation":42}"#,
            r#"{"v":1,"id":"r","type":"host.update.state","operation":"o","state":"unknown"}"#,
            r#"{"v":1,"id":"r","type":"host.update.state","of":"q","operation":"o","state":"accepted"}"#,
            r#"{"v":1,"id":"r","type":"host.update.state","of":"q","operation":"o","state":{"unknown":null}}"#,
            r#"{"v":1,"id":"r","type":"host.update.preview_refused","of":"q","reason":{"unsupported":null}}"#,
            r#"{"v":1,"id":"r","type":"host.update.preview_refused","of":"q","reason":"unsupported","preview":"a"}"#,
        ] {
            assert!(decode_request(fixture.as_bytes()).is_err(), "{fixture}");
            assert!(decode_response(fixture.as_bytes()).is_err(), "{fixture}");
        }
    }

    #[test]
    fn host_update_v1_preserves_envelope_error_classification() {
        use host_update_v1::*;
        assert_eq!(
            decode_request(br#"{"v":2,"id":"r","type":"host.update.preview","extra":true}"#),
            Err(DecodeError::Version {
                id: Some("r".into()),
                v: 2,
            })
        );
        assert_eq!(
            decode_request(br#"{"v":1,"id":"r","type":"future.update.v2"}"#),
            Err(DecodeError::UnknownType {
                id: Some("r".into()),
                kind: "future.update.v2".into(),
            })
        );
        assert!(matches!(
            decode_request(br#"{"v":1,"v":1,"id":"r","type":"host.update.preview"}"#),
            Err(DecodeError::Bad { id: Some(id), .. }) if id == "r"
        ));
        assert!(
            decode_request(br#"{"v":1,"id":"r","id":"other","type":"host.update.preview"}"#)
                .is_err()
        );
        assert!(decode_request(
            br#"{"v":1,"id":"r","type":"host.update.preview","type":"host.update.status","operation":"op"}"#
        )
        .is_err());
        let oversized = format!(
            r#"{{"v":1,"id":"r","type":"host.update.preview"}}{}"#,
            " ".repeat(4096)
        );
        assert!(matches!(
            decode_request(oversized.as_bytes()),
            Err(DecodeError::Bad { reason, .. }) if reason.contains("4096 bytes")
        ));
    }

    #[test]
    fn host_update_v1_bounds_are_in_bytes() {
        use host_update_v1::*;
        let confirm = |preview: &str| {
            decode_request(
                &serde_json::to_vec(&serde_json::json!({
                    "v":1, "id":"op", "type":"host.update.confirm", "preview":preview
                }))
                .unwrap(),
            )
        };
        let limit = "é".repeat(128);
        assert!(confirm(&limit).is_ok());
        for invalid in ["", " ", "a\nb", &format!("{limit}x")] {
            assert!(confirm(invalid).is_err());
        }
        for size in [MAX_ID_BYTES, MAX_ID_BYTES + 1] {
            let operation = "a".repeat(size);
            let status = format!(
                r#"{{"v":1,"id":"r","type":"host.update.status","operation":"{operation}"}}"#
            );
            assert_eq!(
                decode_request(status.as_bytes()).is_ok(),
                size == MAX_ID_BYTES
            );
        }
        let oversized = format!(
            r#"{{"v":1,"id":"r","type":"host.update.preview"}}{}"#,
            " ".repeat(4096)
        );
        assert!(matches!(
            decode_request(oversized.as_bytes()),
            Err(DecodeError::Bad { reason, .. }) if reason.contains("4096 bytes")
        ));
    }

    fn agent_text(text: &str) -> ConversationMessage {
        ConversationMessage {
            heard: None,
            voice: None,
            spoken: false,
            suggested_replies: Vec::new(),
            question: None,
            held_task: None,
            task_event: None,
            routine: None,
            conversation: ConversationId::new("c-1").unwrap(),
            agent: "lab/main".into(),
            from: "agent".into(),
            text: text.into(),
            kind: "reply".into(),
            time: 1_700_000_000,
            seq: 1,
            attachments: Vec::new(),
        }
    }

    /// The largest the piece's envelope can be: the longest id, the
    /// widest `seq`.
    fn sealed_size(message: &ConversationMessage, text: &str) -> usize {
        let id = MessageId::new("i".repeat(MAX_ID_BYTES)).unwrap();
        let piece = ConversationMessage {
            text: text.into(),
            seq: i64::MIN,
            ..message.clone()
        };
        encode_line(&Envelope::new(id, ToDevice::Message(piece))).len()
    }

    #[test]
    fn a_text_that_fits_stays_whole() {
        let message = agent_text("hello");
        assert_eq!(split_text(&message), ["hello"]);
    }

    #[test]
    fn a_long_text_is_cut_into_pieces_that_each_fit() {
        // Characters of one to four bytes, and some JSON escapes to six
        let text: String = "aé€😀\"\u{1}\n".repeat(20_000);
        let message = agent_text(&text);
        let pieces = split_text(&message);
        assert!(pieces.len() > 1);
        assert_eq!(pieces.concat(), text);
        for piece in &pieces {
            assert!(sealed_size(&message, piece) <= MAX_DEVICE_MESSAGE);
        }
        // Nearly full: no piece but the last is left far below the limit
        let first = sealed_size(&message, &pieces[0]);
        assert!(first > MAX_DEVICE_MESSAGE - ID_AND_SEQ_ROOM - 8, "{first}");
    }

    #[test]
    fn approval_close_device_message_round_trips() {
        let fixture = br#"{"v":1,"id":"m-close","type":"approval.close","request":"r1"}"#;
        let message = decode_from_device(fixture).unwrap();
        assert_eq!(
            message.body,
            FromDevice::ApprovalClose {
                request: "r1".into()
            }
        );
        assert!(FROM_DEVICE_TYPES.contains(&"approval.close"));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&encode_line(&message)).unwrap(),
            serde_json::from_slice::<serde_json::Value>(fixture).unwrap()
        );
    }

    #[test]
    fn authenticated_host_capabilities_are_optional_and_round_trip() {
        for (fixture, capabilities) in [
            (
                r#"{"v":1,"id":"m-auth","type":"authenticated","person":"owner@example.com"}"#,
                vec![],
            ),
            (
                r#"{"v":1,"id":"m-auth","type":"authenticated","person":"owner@example.com","capabilities":["approval.close"]}"#,
                vec!["approval.close".to_owned()],
            ),
        ] {
            let message = decode_to_device(fixture.as_bytes()).unwrap();
            assert_eq!(
                message.body,
                ToDevice::Authenticated {
                    person: "owner@example.com".into(),
                    capabilities,
                }
            );
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&encode_line(&message)).unwrap(),
                serde_json::from_str::<serde_json::Value>(fixture).unwrap()
            );
        }
    }

    fn command(name: &str, description: &str, args: Option<&str>) -> Command {
        Command {
            name: name.into(),
            description: description.into(),
            args: args.map(Into::into),
        }
    }

    #[test]
    fn commands_keep_valid_names_once_each_on_one_line() {
        let kept = commands_for_devices(vec![
            command("new", "Start a new\n  session", Some("[name]")),
            command("/model", "Switch model", Some("  ")),
            command("new", "again", None),
            command("Bad Name", "spaces and capitals", None),
            command("", "empty", None),
            command(&"x".repeat(33), "too long", None),
            command("reload_mcp", &"d".repeat(200), None),
            command(
                "usage",
                "Show\u{202E}tsoc \u{2066}usage\u{2069}\u{200B} \u{1b}[31m",
                Some("[\u{2028}days\u{0}]"),
            ),
            command("tools", "\u{202E}\u{200B}", Some("\u{2067}")),
        ]);
        assert_eq!(
            kept,
            [
                command("new", "Start a new session", Some("[name]")),
                command("model", "Switch model", None),
                command("reload_mcp", &"d".repeat(MAX_COMMAND_DESCRIPTION), None),
                command("usage", "Showtsoc usage [31m", Some("[ days]")),
                command("tools", "", None),
            ]
        );
    }

    #[test]
    fn commands_stop_where_a_message_would_not_fit_a_noise_message() {
        let many = (0..2_000)
            .map(|i| {
                command(
                    &format!("c{i}"),
                    &"é".repeat(MAX_COMMAND_DESCRIPTION),
                    Some("[x]"),
                )
            })
            .collect();
        let kept = commands_for_devices(many);
        assert!(!kept.is_empty() && kept.len() < 2_000);
        let line = encode_line(&Envelope::new(
            MessageId::new("m-1").unwrap(),
            ToDevice::Commands {
                agent: "lab/main".into(),
                commands: kept,
            },
        ));
        assert!(line.len() < 65_519 - 16, "{} bytes", line.len());
    }

    #[test]
    fn opening_a_held_task_board_names_the_exact_card_and_correlates_the_link() {
        let request = br#"{"v":1,"id":"open-1","type":"held_task.board","agent":"lab/lead","task":"app/t_same","revision":12}"#;
        let decoded = decode_from_device(request).unwrap();
        assert_eq!(decoded.id.as_str(), "open-1");
        assert_eq!(
            decoded.body,
            FromDevice::HeldTaskBoard {
                agent: "lab/lead".into(),
                task: HeldTaskId::new("app/t_same").unwrap(),
                revision: 12,
            }
        );
        assert_eq!(decode_from_device(&encode_line(&decoded)).unwrap(), decoded);

        let response = Envelope::new(
            MessageId::new("link-1").unwrap(),
            ToDevice::HeldTaskBoardLink {
                of: decoded.id,
                path: format!("/task-board/open#{}", "A".repeat(43)),
            },
        );
        let line = encode_line(&response);
        assert!(String::from_utf8_lossy(&line).contains(r#""type":"held_task.board.link""#));
        assert_eq!(decode_to_device(&line).unwrap(), response);
    }

    #[test]
    fn opening_a_held_task_board_requires_a_valid_task_and_an_explicit_revision() {
        for request in [
            r#"{"v":1,"id":"open-1","type":"held_task.board","agent":"lab/lead","task":"","revision":12}"#,
            r#"{"v":1,"id":"open-1","type":"held_task.board","agent":"lab/lead","task":"t1","revision":-1}"#,
            r#"{"v":1,"id":"open-1","type":"held_task.board","agent":"lab/lead","task":"t1"}"#,
        ] {
            assert!(matches!(
                decode_from_device(request.as_bytes()),
                Err(DecodeError::Bad { .. })
            ));
        }
    }

    #[test]
    fn a_board_handoff_requires_the_bridge_path_and_one_fragment_ticket() {
        let ticket = "A".repeat(43);
        for path in [
            format!("//example.net/task-board/open#{ticket}"),
            format!("https://example.net/task-board/open#{ticket}"),
            format!("/task-board/open/{ticket}"),
            format!("/task-board/open?ticket={ticket}"),
            format!("/task-board/open#{ticket}/extra"),
            format!("/task-board/open#{ticket}="),
            format!("/task-board/open#{}+", "A".repeat(42)),
            "/task-board/open#".to_owned(),
        ] {
            let line = encode_line(&Envelope::new(
                MessageId::new("link-1").unwrap(),
                ToDevice::HeldTaskBoardLink {
                    of: MessageId::new("open-1").unwrap(),
                    path,
                },
            ));
            assert!(matches!(
                decode_to_device(&line),
                Err(DecodeError::Bad { .. })
            ));
        }
    }

    #[test]
    fn device_messages_round_trip() {
        let id = || MessageId::new("m-1").unwrap();
        for body in [
            FromDevice::Auth {
                device: "d1".into(),
                sig: "c2ln".into(),
                capabilities: vec![Capability::RuntimeApprovalScopes],
            },
            FromDevice::Agents,
            FromDevice::HeldTaskGet {
                agent: "lab/lead".into(),
                task: crate::HeldTaskId::new("app/t_same").unwrap(),
            },
            FromDevice::QuestionClose {
                question: crate::QuestionId::new("q1").unwrap(),
                revision: 2,
            },
            FromDevice::OpenItemDismiss {
                kind: crate::open_items::OpenItemKind::Question,
                item: "q1".into(),
                agent: Some("lab/main".into()),
                version: "question:1".into(),
            },
            FromDevice::Audit { before: None },
            FromDevice::Audit { before: Some(42) },
            FromDevice::MessageSend {
                spoken: false,
                voice: None,
                conversation: ConversationId::new("c-1").unwrap(),
                text: "hi".into(),
            },
            FromDevice::Sync {
                since: 4,
                open_items: false,
            },
            FromDevice::GroupNew {
                conversation: ConversationId::new("g-1").unwrap(),
                members: vec!["lab/main".into(), "lab/coder".into()],
                title: None,
            },
            FromDevice::GroupStop {
                conversation: ConversationId::new("g-1").unwrap(),
            },
            FromDevice::ConversationRead {
                conversation: ConversationId::new("c-1").unwrap(),
                seq: 7,
            },
            FromDevice::DeviceForget,
            FromDevice::AttachmentGet {
                attachment: "a-1".into(),
                offset: 45_000,
            },
            FromDevice::PairRequest {
                name: "Pixel".into(),
                device_key: "a2V5".into(),
                proof: "cHJvb2Y".into(),
                sig: "c2ln".into(),
                push: None,
            },
        ] {
            let line = encode_line(&Envelope::new(id(), body.clone()));
            assert_eq!(decode_from_device(&line).unwrap().body, body);
        }
        // A pairing request must carry the device key's signature.
        let unsigned = br#"{"v":1,"id":"m","type":"pair.request","name":"Pixel","device_key":"a2V5","proof":"cHJvb2Y"}"#;
        assert!(matches!(
            decode_from_device(unsigned),
            Err(DecodeError::Bad { .. })
        ));
        let body = ToDevice::Message(ConversationMessage {
            heard: None,
            voice: None,
            spoken: false,
            suggested_replies: Vec::new(),
            conversation: ConversationId::new("c-1").unwrap(),
            agent: "lab/main".into(),
            from: "agent".into(),
            text: "hello".into(),
            kind: "reply".into(),
            time: 1_800_000_000,
            seq: 7,
            question: None,
            held_task: None,
            task_event: None,
            routine: None,
            attachments: vec![Attachment {
                id: "a-1".into(),
                mime: "image/png".into(),
                name: "unicorn.png".into(),
                size: 1_962_976,
            }],
        });
        let line = encode_line(&Envelope::new(id(), body.clone()));
        assert_eq!(decode_to_device(&line).unwrap().body, body);
        let body = ToDevice::Conversation(ConversationInfo {
            conversation: ConversationId::new("c-1").unwrap(),
            agent: "lab/main".into(),
            title: Some("Weather in Lyon".into()),
            titled_by: Some("agent".into()),
            read: Some(7),
            archived: false,
            revision: 0,
            home: false,
            members: Vec::new(),
            usage: None,
        });
        let line = encode_line(&Envelope::new(id(), body.clone()));
        assert_eq!(decode_to_device(&line).unwrap().body, body);
        // Only Home says so.
        assert!(!String::from_utf8_lossy(&line).contains("home"));
        let home = ToDevice::Conversation(ConversationInfo {
            conversation: ConversationId::new("home.lab.main").unwrap(),
            agent: "lab/main".into(),
            title: Some("Home".into()),
            titled_by: Some("person".into()),
            read: None,
            archived: false,
            revision: 0,
            home: true,
            members: Vec::new(),
            usage: None,
        });
        let line = encode_line(&Envelope::new(id(), home.clone()));
        assert_eq!(decode_to_device(&line).unwrap().body, home);
        // A group: its sandbox, its members, and where its discussion is.
        let group = ToDevice::Conversation(ConversationInfo {
            conversation: ConversationId::new("g-1").unwrap(),
            agent: "lab".into(),
            title: Some("Launch".into()),
            titled_by: Some("person".into()),
            read: None,
            archived: false,
            revision: 0,
            home: false,
            members: vec!["lab/main".into(), "lab/coder".into()],
            usage: None,
        });
        let line = encode_line(&Envelope::new(id(), group.clone()));
        assert!(String::from_utf8_lossy(&line).contains(r#""members":["lab/main","lab/coder"]"#));
        assert_eq!(decode_to_device(&line).unwrap().body, group);
        let state = ToDevice::GroupState(GroupState {
            conversation: ConversationId::new("g-1").unwrap(),
            state: "working".into(),
            round: 0,
            max_rounds: 3,
            members: vec![
                MemberTurn {
                    agent: "lab/main".into(),
                    turn: Some("replied".into()),
                },
                MemberTurn {
                    agent: "lab/coder".into(),
                    turn: Some("working".into()),
                },
            ],
            reason: None,
        });
        let line = encode_line(&Envelope::new(id(), state.clone()));
        assert_eq!(decode_to_device(&line).unwrap().body, state);
        let line = encode_line(&Envelope::new(id(), home.clone()));
        assert!(String::from_utf8_lossy(&line).contains(r#""home":true"#));
        assert_eq!(decode_to_device(&line).unwrap().body, home);
        // A conversation never read carries no `read`, and is no Home.
        let unread =
            br#"{"v":1,"id":"m","type":"conversation","conversation":"c-1","agent":"lab/main"}"#;
        assert!(matches!(
            decode_to_device(unread).unwrap().body,
            ToDevice::Conversation(ConversationInfo {
                read: None,
                home: false,
                ..
            })
        ));
        assert!(decode_to_device(br#"{"v":1,"id":"m","type":"teleport"}"#).is_err());
    }

    #[test]
    fn archive_requests_are_explicit_and_conversation_metadata_defaults_to_active() {
        for archived in [true, false] {
            let body = FromDevice::ConversationArchive {
                conversation: ConversationId::new("c-1").unwrap(),
                archived,
            };
            let line = encode_line(&Envelope::new(MessageId::new("a-1").unwrap(), body.clone()));
            assert_eq!(decode_from_device(&line).unwrap().body, body);
        }
        for suffix in ["", ",\"archived\":null", ",\"archived\":\"true\""] {
            let line = format!(
                r#"{{"v":1,"id":"a-1","type":"conversation.archive","conversation":"c-1"{suffix}}}"#
            );
            assert!(matches!(
                decode_from_device(line.as_bytes()),
                Err(DecodeError::Bad { .. })
            ));
        }
        let old =
            br#"{"v":1,"id":"m","type":"conversation","conversation":"c-1","agent":"lab/main"}"#;
        let ToDevice::Conversation(mut info) = decode_to_device(old).unwrap().body else {
            panic!("not conversation metadata");
        };
        assert!(!info.archived);
        assert_eq!(info.revision, 0);
        for archived in [true, false] {
            info.archived = archived;
            let body = ToDevice::Conversation(info.clone());
            let line = encode_line(&Envelope::new(MessageId::new("m").unwrap(), body.clone()));
            assert_eq!(decode_to_device(&line).unwrap().body, body);
            assert_eq!(
                String::from_utf8_lossy(&line).contains("archived"),
                archived
            );
            assert!(!String::from_utf8_lossy(&line).contains("revision"));
        }
        info.revision = 7;
        let body = ToDevice::Conversation(info);
        let line = encode_line(&Envelope::new(MessageId::new("m").unwrap(), body.clone()));
        assert!(String::from_utf8_lossy(&line).contains(r#""revision":7"#));
        assert_eq!(decode_to_device(&line).unwrap().body, body);
        assert!(matches!(
            decode_to_device(br#"{"v":1,"id":"m","type":"conversation","conversation":"c-1","agent":"lab/main","revision":-1}"#),
            Err(DecodeError::Bad { .. })
        ));
    }

    #[test]
    fn a_full_attachment_chunk_fits_in_a_noise_message() {
        use base64::Engine as _;
        let data =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vec![0xA5; ATTACHMENT_CHUNK]);
        let body = ToDevice::AttachmentData {
            attachment: "0b8f5f0e-4a1d-4f0f-8a43-6c2a7e9d1b21".into(),
            offset: 1_000_000_000,
            size: 2_000_000_000,
            data,
        };
        let line = encode_line(&Envelope::new(
            MessageId::new("0b8f5f0e-4a1d-4f0f-8a43-6c2a7e9d1b22").unwrap(),
            body,
        ));
        // A Noise transport message is 65,535 bytes, its tag 16 of them.
        assert!(line.len() <= 65_535 - 16, "{} bytes", line.len());
    }
    #[test]
    fn provisioning_responses_round_trip_and_older_auth_still_reads() {
        let id = MessageId::new("request").unwrap();
        for body in [
            ToDevice::Authenticated {
                person: "owner@example.org".into(),
                capabilities: vec!["sandboxes".into()],
            },
            ToDevice::SandboxesList {
                sandboxes: vec![
                    SandboxInfo {
                        sandbox: "lab".into(),
                        runtime: None,
                        state: "created".into(),
                        runtime_version: None,
                        runtime_release: None,
                        runtime_outdated: None,
                    },
                    SandboxInfo {
                        sandbox: "home".into(),
                        runtime: Some("hermes".into()),
                        state: "running".into(),
                        runtime_version: Some("0.23.1".into()),
                        runtime_release: Some(RuntimeRelease {
                            version: "0.23.2".into(),
                            checked: true,
                        }),
                        runtime_outdated: Some(true),
                    },
                ],
            },
            ToDevice::RuntimesList {
                runtimes: vec![RuntimeInfo {
                    runtime: "hermes".into(),
                    name: "Hermes".into(),
                    description: "An agent runtime".into(),
                }],
            },
            ToDevice::OperationProgress {
                of: id.clone(),
                operation: "runtime.install".into(),
                sandbox: "lab".into(),
                message: "Installing".into(),
            },
            ToDevice::SandboxCreated {
                of: id.clone(),
                sandbox: "lab".into(),
            },
            ToDevice::RuntimeUpdatePreviewed(RuntimeUpdatePreviewed {
                of: id.clone(),
                sandbox: "lab".into(),
                preview: "p-1".into(),
                runtime: "hermes".into(),
                runtime_version: Some("0.23.1".into()),
                runtime_release: None,
                activity: Some(0),
                policy_missing: vec!["github.com".into()],
            }),
            ToDevice::RuntimeUpdateState(RuntimeUpdateState {
                of: id.clone(),
                operation: id.clone(),
                sandbox: "lab".into(),
                progress: RuntimeUpdateProgress {
                    version_after: Some("0.23.2".into()),
                    services: Some(UpdateServices::Paused),
                    audit_recorded: Some(true),
                    ..RuntimeUpdateProgress::only(UpdateState::Finished, None)
                },
            }),
            ToDevice::RuntimeInstalled {
                of: id.clone(),
                sandbox: "lab".into(),
                runtime: "hermes".into(),
                login: "enclos connect lab -- hermes setup".into(),
                note: Some(
                    "Installed, but the settings this first install created no longer hold what enclos set: check `enclos audit` on the host."
                        .into(),
                ),
            },
        ] {
            let line = encode_line(&Envelope::new(id.clone(), body.clone()));
            assert_eq!(decode_to_device(&line).unwrap().body, body);
        }
        assert_eq!(
            decode_to_device(
                br#"{"v":1,"id":"m","type":"authenticated","person":"owner@example.org"}"#
            )
            .unwrap()
            .body,
            ToDevice::Authenticated {
                person: "owner@example.org".into(),
                capabilities: vec![]
            }
        );
        assert!(
            decode_from_device(br#"{"v":1,"id":"m","type":"sandbox.create","sandbox":"lab"}"#)
                .is_err(),
            "creation must explicitly select a policy template"
        );
        // An older bridge's list reads, with no versions; what the host does
        // not know is left out, not sent as null (ADR 0074, proposed).
        let older = br#"{"v":1,"id":"m","type":"sandboxes.list","sandboxes":[{"sandbox":"lab","runtime":"hermes","state":"running"}]}"#;
        let ToDevice::SandboxesList { sandboxes } = decode_to_device(older).unwrap().body else {
            panic!("a sandboxes.list")
        };
        assert_eq!(sandboxes[0].runtime_version, None);
        assert_eq!(sandboxes[0].runtime_release, None);
        assert_eq!(sandboxes[0].runtime_outdated, None);
        let sent = serde_json::to_value(&sandboxes[0]).unwrap();
        assert_eq!(
            sent,
            serde_json::json!({"sandbox": "lab", "runtime": "hermes", "state": "running"})
        );
    }

    #[test]
    fn runtime_installed_without_note_decodes_with_none_and_omits_it() {
        let older = br#"{"v":1,"id":"m","type":"runtime.installed","of":"req-1","sandbox":"lab","runtime":"hermes","login":"enclos connect lab -- hermes setup"}"#;
        let decoded = decode_to_device(older).unwrap().body;
        assert_eq!(
            decoded,
            ToDevice::RuntimeInstalled {
                of: MessageId::new("req-1").unwrap(),
                sandbox: "lab".into(),
                runtime: "hermes".into(),
                login: "enclos connect lab -- hermes setup".into(),
                note: None,
            }
        );
        let sent = serde_json::to_value(&decoded).unwrap();
        assert!(sent.get("note").is_none());
    }

    #[test]
    fn deletion_messages_are_typed_and_require_a_conversation_id() {
        let request = br#"{"v":1,"id":"d1","type":"conversation.delete","conversation":"c-1"}"#;
        assert!(
            matches!(decode_from_device(request).unwrap().body, FromDevice::ConversationDelete { conversation } if conversation.as_str()=="c-1")
        );
        assert!(decode_from_device(br#"{"v":1,"id":"d1","type":"conversation.delete"}"#).is_err());
        let response = br#"{"v":1,"id":"d2","type":"conversation.deleted","conversation":"c-1"}"#;
        assert!(
            matches!(decode_to_device(response).unwrap().body, ToDevice::ConversationDeleted { conversation } if conversation.as_str()=="c-1")
        );
    }

    #[test]
    fn forgetting_names_one_agent_and_the_removed_list_names_each() {
        let request = br#"{"v":1,"id":"f1","type":"agent.forget","agent":"lab/coder"}"#;
        assert_eq!(
            decode_from_device(request).unwrap().body,
            FromDevice::AgentForget {
                agent: "lab/coder".into()
            }
        );
        assert!(decode_from_device(br#"{"v":1,"id":"f1","type":"agent.forget"}"#).is_err());
        assert_eq!(
            decode_from_device(br#"{"v":1,"id":"r1","type":"agents.removed"}"#)
                .unwrap()
                .body,
            FromDevice::AgentsRemoved
        );
        let list = ToDevice::AgentsRemovedList {
            agents: vec!["lab/coder".into(), "lab/main".into()],
        };
        let wire = encode_line(&Envelope::new(MessageId::new("r2").unwrap(), list.clone()));
        assert_eq!(decode_to_device(&wire).unwrap().body, list);
        assert_eq!(AGENT_FORGET, "agent.forget");
    }
    #[test]
    fn invalid_optional_reply_metadata_never_hides_the_message() {
        let message = agent_text("Still readable");
        for replies in [
            serde_json::json!(["Same", "Same"]),
            serde_json::json!([1]),
            serde_json::json!(["two\nlines"]),
            serde_json::json!("not an array"),
        ] {
            let mut json = serde_json::to_value(&message).unwrap();
            json["suggested_replies"] = replies;
            let decoded: ConversationMessage = serde_json::from_value(json).unwrap();
            assert_eq!(decoded.text, "Still readable");
            assert!(decoded.suggested_replies.is_empty());
        }
    }
}

#[cfg(test)]
mod audit_compatibility_tests {
    use super::*;
    #[test]
    fn authenticated_capabilities_preserve_all_features_together() {
        let body = ToDevice::Authenticated {
            person: "alice".into(),
            capabilities: vec!["approval.close".into(), "sandboxes".into(), "audit".into()],
        };
        let wire = encode_line(&Envelope::new(
            MessageId::new("auth").unwrap(),
            body.clone(),
        ));
        assert_eq!(decode_to_device(&wire).unwrap().body, body);
    }

    #[test]
    fn older_authenticated_messages_have_no_audit_capability() {
        let auth = decode_to_device(br#"{"v":1,"id":"m","type":"authenticated","person":"alice"}"#)
            .unwrap();
        assert!(
            matches!(auth.body, ToDevice::Authenticated { capabilities, .. } if capabilities.is_empty())
        );
    }
}

#[cfg(test)]
mod usage_tests {
    use super::*;
    use crate::usage::{
        AgentUsage, MAX_CALL_TOKENS, MAX_COSTED_AGENTS, MAX_COSTED_AGENTS_WITH_SERIES, MAX_POINTS,
        MAX_REPORT_AGENTS, MAX_REPORT_AGENTS_WITH_SERIES, MAX_REPORT_SANDBOXES, MAX_SCOPED_SERIES,
        MAX_SERIES, SandboxTotal, UsageCost, UsagePoint, UsageSeries, UsageTokens, UsageTotal,
    };

    #[test]
    fn a_usage_window_is_asked_and_answered_by_agent() {
        let ask = decode_from_device(br#"{"v":1,"id":"u1","type":"usage.get","since":1800000000}"#)
            .unwrap();
        assert_eq!(
            ask.body,
            FromDevice::UsageGet {
                since: 1_800_000_000,
                bucket: None,
                offset: None,
                sandbox: None,
                agent: None,
                cost: false,
            }
        );
        let report = ToDevice::UsageReport {
            of: MessageId::new("u1").unwrap(),
            since: 1_799_996_400,
            outside: false,
            bucket: None,
            series: Vec::new(),
            agents: vec![AgentUsage {
                agent: "lab/main".into(),
                outside: false,
                total: UsageTotal {
                    calls: 26,
                    tokens: UsageTokens {
                        input: Some(83_087),
                        output: Some(6_084),
                        cache_read: Some(762_752),
                        ..UsageTokens::default()
                    },
                },
                cost: None,
            }],
            sandboxes: Vec::new(),
            sum: Vec::new(),
        };
        let wire = encode_line(&Envelope::new(MessageId::new("r").unwrap(), report.clone()));
        assert_eq!(decode_to_device(&wire).unwrap().body, report);
    }

    #[test]
    fn a_usage_window_may_ask_for_series_and_an_older_request_still_reads() {
        let ask = decode_from_device(
            br#"{"v":1,"id":"u1","type":"usage.get","since":0,"bucket":86400,"offset":-32400}"#,
        )
        .unwrap();
        assert_eq!(
            ask.body,
            FromDevice::UsageGet {
                since: 0,
                bucket: Some(86_400),
                offset: Some(-32_400),
                sandbox: None,
                agent: None,
                cost: false,
            }
        );
        let report = ToDevice::UsageReport {
            of: MessageId::new("u1").unwrap(),
            since: 0,
            agents: Vec::new(),
            outside: true,
            bucket: Some(86_400),
            series: vec![UsageSeries {
                agent: "lab/main".into(),
                points: vec![UsagePoint {
                    at: 1_799_971_200,
                    calls: 3,
                    tokens: Some(1_234),
                    cost: None,
                }],
            }],
            sandboxes: Vec::new(),
            sum: Vec::new(),
        };
        let wire = encode_line(&Envelope::new(MessageId::new("r").unwrap(), report.clone()));
        assert_eq!(decode_to_device(&wire).unwrap().body, report);
        // A report of an older bridge has none of them.
        let old = decode_to_device(
            br#"{"v":1,"id":"r","type":"usage.report","of":"u1","since":0,"agents":[]}"#,
        )
        .unwrap();
        assert!(
            matches!(old.body, ToDevice::UsageReport { outside: false, bucket: None, series, sandboxes, sum, .. } if series.is_empty() && sandboxes.is_empty() && sum.is_empty())
        );
    }

    #[test]
    fn a_window_of_one_sandbox_or_agent_is_answered_with_costs_and_its_sum_over_time() {
        let ask = decode_from_device(
            br#"{"v":1,"id":"u1","type":"usage.get","since":0,"bucket":86400,"sandbox":"lab","agent":"main"}"#,
        )
        .unwrap();
        assert!(matches!(
            ask.body,
            FromDevice::UsageGet { sandbox: Some(s), agent: Some(a), .. } if s == "lab" && a == "main"
        ));
        let cost = UsageCost {
            usd_micros: 1_250_000,
            included: 0,
            included_usd_micros: 0,
            included_unpriced: 0,
            unpriced: 12,
        };
        let total = UsageTotal {
            calls: 2,
            tokens: UsageTokens {
                input: Some(100),
                ..UsageTokens::default()
            },
        };
        let report = ToDevice::UsageReport {
            of: MessageId::new("u1").unwrap(),
            since: 0,
            agents: vec![AgentUsage {
                agent: "lab/main".into(),
                total,
                outside: false,
                cost: Some(cost),
            }],
            outside: false,
            bucket: Some(86_400),
            series: Vec::new(),
            sandboxes: vec![SandboxTotal {
                sandbox: "lab".into(),
                total,
                cost,
            }],
            sum: vec![UsagePoint {
                at: 86_400,
                calls: 2,
                tokens: Some(100),
                cost: Some(cost),
            }],
        };
        let wire = encode_line(&Envelope::new(MessageId::new("r").unwrap(), report.clone()));
        let text = String::from_utf8(wire.clone()).unwrap();
        assert!(
            text.contains(r#""cost":{"usd_micros":1250000,"unpriced":12}"#),
            "{text}"
        );
        assert_eq!(decode_to_device(&wire).unwrap().body, report);
    }

    fn big_total() -> UsageTotal {
        let big = Some(MAX_CALL_TOKENS * 1_000_000);
        UsageTotal {
            calls: u64::MAX,
            tokens: UsageTokens {
                input: big,
                output: big,
                cache_read: big,
                cache_write: big,
                reasoning: big,
            },
        }
    }

    const BIG_COST: UsageCost = UsageCost {
        usd_micros: u64::MAX,
        included: u64::MAX,
        included_usd_micros: u64::MAX,
        included_unpriced: u64::MAX,
        unpriced: u64::MAX,
    };

    /// A sandbox and an agent name at their longest.
    fn name(i: usize) -> String {
        format!("{:a<40}/{:b<64}", i, i)
    }

    fn agents(n: usize, cost: bool) -> Vec<AgentUsage> {
        (0..n)
            .map(|i| AgentUsage {
                agent: name(i),
                outside: true,
                total: big_total(),
                cost: cost.then_some(BIG_COST),
            })
            .collect()
    }

    fn sandboxes(n: usize) -> Vec<SandboxTotal> {
        (0..n)
            .map(|i| SandboxTotal {
                sandbox: format!("{:a<40}", i),
                total: big_total(),
                cost: BIG_COST,
            })
            .collect()
    }

    fn points(cost: Option<UsageCost>) -> Vec<UsagePoint> {
        vec![
            UsagePoint {
                at: u64::MAX,
                calls: u64::MAX,
                tokens: Some(u64::MAX),
                cost,
            };
            MAX_POINTS
        ]
    }

    fn series(n: usize) -> Vec<UsageSeries> {
        (0..n)
            .map(|i| UsageSeries {
                agent: name(i),
                points: points(None),
            })
            .collect()
    }

    fn fits(report: ToDevice) {
        let wire = encode_line(&Envelope::new(MessageId::new("r").unwrap(), report));
        assert!(wire.len() <= MAX_DEVICE_MESSAGE, "{} bytes", wire.len());
    }

    #[test]
    fn the_largest_usage_report_fits_one_device_message() {
        // Without costs, as an older device asks.
        fits(ToDevice::UsageReport {
            of: MessageId::new("u".repeat(MAX_ID_BYTES)).unwrap(),
            since: u64::MAX,
            outside: true,
            bucket: None,
            series: Vec::new(),
            agents: agents(MAX_REPORT_AGENTS, false),
            sandboxes: Vec::new(),
            sum: Vec::new(),
        });
        // With them.
        fits(ToDevice::UsageReport {
            of: MessageId::new("u".repeat(MAX_ID_BYTES)).unwrap(),
            since: u64::MAX,
            outside: true,
            bucket: None,
            series: Vec::new(),
            agents: agents(MAX_COSTED_AGENTS, true),
            sandboxes: sandboxes(MAX_REPORT_SANDBOXES),
            sum: Vec::new(),
        });
    }

    #[test]
    fn the_largest_usage_report_with_series_fits_one_device_message() {
        fits(ToDevice::UsageReport {
            of: MessageId::new("u".repeat(MAX_ID_BYTES)).unwrap(),
            since: u64::MAX,
            agents: agents(MAX_REPORT_AGENTS_WITH_SERIES, false),
            outside: true,
            bucket: Some(86_400),
            series: series(MAX_SERIES),
            sandboxes: Vec::new(),
            sum: Vec::new(),
        });
        fits(ToDevice::UsageReport {
            of: MessageId::new("u".repeat(MAX_ID_BYTES)).unwrap(),
            since: u64::MAX,
            agents: agents(MAX_COSTED_AGENTS_WITH_SERIES, true),
            outside: true,
            bucket: Some(86_400),
            series: series(MAX_SERIES),
            sandboxes: sandboxes(MAX_REPORT_SANDBOXES),
            sum: Vec::new(),
        });
    }

    #[test]
    fn the_largest_report_of_one_sandbox_with_its_sum_fits_one_device_message() {
        fits(ToDevice::UsageReport {
            of: MessageId::new("u".repeat(MAX_ID_BYTES)).unwrap(),
            since: u64::MAX,
            agents: agents(MAX_COSTED_AGENTS_WITH_SERIES, true),
            outside: true,
            bucket: Some(86_400),
            series: series(MAX_SCOPED_SERIES),
            sandboxes: sandboxes(1),
            sum: points(Some(BIG_COST)),
        });
    }
}

#[test]
fn old_auth_packets_negotiate_no_native_scope_extension() {
    let old = br#"{"v":1,"id":"auth","type":"auth","device":"phone","sig":"sig"}"#;
    assert!(matches!(decode_from_device(old).unwrap().body,
            FromDevice::Auth { capabilities, .. } if capabilities.is_empty()));
}

#[test]
fn pause_device_messages_and_capabilities_round_trip() {
    assert_eq!(PAUSE, "pause");
    assert_eq!(PAUSE_SUBSET, "pause.subset");
    assert!(FROM_DEVICE_TYPES.contains(&"pause"));
    assert!(FROM_DEVICE_TYPES.contains(&"resume"));
    assert!(TO_DEVICE_TYPES.contains(&"pause.state"));
    assert!(TO_DEVICE_TYPES.contains(&"pause.result"));

    let auth = br#"{"v":1,"id":"a1","type":"auth","device":"d1","sig":"s","capabilities":["pause","pause.subset"]}"#;
    let decoded = decode_from_device(auth).unwrap();
    assert_eq!(
        decoded.body,
        FromDevice::Auth {
            device: "d1".into(),
            sig: "s".into(),
            capabilities: vec![Capability::Pause, Capability::PauseSubset],
        }
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&encode_line(&decoded)).unwrap(),
        serde_json::from_slice::<serde_json::Value>(auth).unwrap()
    );

    let id = MessageId::new("p-1").unwrap();
    for (fixture, expected) in [
        (
            r#"{"v":1,"id":"p-1","type":"pause"}"#,
            FromDevice::Pause {
                revision: None,
                sandboxes: None,
            },
        ),
        (
            r#"{"v":1,"id":"p-1","type":"pause","revision":7,"sandboxes":["lab","home"]}"#,
            FromDevice::Pause {
                revision: Some(7),
                sandboxes: Some(vec!["lab".into(), "home".into()]),
            },
        ),
        (
            r#"{"v":1,"id":"p-1","type":"resume"}"#,
            FromDevice::Resume {
                revision: None,
                sandboxes: None,
            },
        ),
        (
            r#"{"v":1,"id":"p-1","type":"resume","revision":8,"sandboxes":["lab"]}"#,
            FromDevice::Resume {
                revision: Some(8),
                sandboxes: Some(vec!["lab".into()]),
            },
        ),
    ] {
        let decoded = decode_from_device(fixture.as_bytes()).unwrap();
        assert_eq!(decoded.body, expected);
        let wire = encode_line(&Envelope::new(id.clone(), expected));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&wire).unwrap(),
            serde_json::from_str::<serde_json::Value>(fixture).unwrap()
        );
    }
}

#[test]
fn pause_state_and_result_round_trip_and_refuse_unknown_words() {
    let id = MessageId::new("s-1").unwrap();
    let of = MessageId::new("p-1").unwrap();

    let state = ToDevice::PauseState {
        paused: false,
        partly: true,
        waiting: None,
        since: Some("2026-11-25T17:00:00Z".into()),
        by: Some("alice@example.com (device d1, request p-1)".into()),
        revision: 42,
        sandboxes: vec![
            PauseSandboxState {
                sandbox: "lab".into(),
                paused: true,
                state: "running".into(),
                why: None,
            },
            PauseSandboxState {
                sandbox: "home".into(),
                paused: false,
                state: "running".into(),
                why: Some(PauseWhy::NotCovered),
            },
            PauseSandboxState {
                sandbox: "rel".into(),
                paused: false,
                state: "running".into(),
                why: Some(PauseWhy::Released),
            },
            PauseSandboxState {
                sandbox: "idle".into(),
                paused: false,
                state: "stopped".into(),
                why: Some(PauseWhy::NothingToPause),
            },
            PauseSandboxState {
                sandbox: "stuck".into(),
                paused: false,
                state: "running".into(),
                why: Some(PauseWhy::WouldNotStop),
            },
            PauseSandboxState {
                sandbox: "owed".into(),
                paused: false,
                state: "running".into(),
                why: Some(PauseWhy::WouldNotStart),
            },
        ],
    };
    let wire = encode_line(&Envelope::new(id.clone(), state.clone()));
    assert_eq!(decode_to_device(&wire).unwrap().body, state);
    let val: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    assert!(val.get("waiting").is_none());
    assert!(val["sandboxes"][0].get("why").is_none());

    // Host switch result: `sandboxes` is absent.
    let host_result = ToDevice::PauseResult {
        of: of.clone(),
        paused: true,
        partly: false,
        revision: 43,
        sandboxes: None,
    };
    let wire = encode_line(&Envelope::new(id.clone(), host_result.clone()));
    assert_eq!(decode_to_device(&wire).unwrap().body, host_result);
    let val: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    assert!(val.get("sandboxes").is_none());

    // Subset result with all seven closed outcomes.
    let subset_result = ToDevice::PauseResult {
        of,
        paused: false,
        partly: true,
        revision: 44,
        sandboxes: Some(vec![
            PauseSandboxOutcome {
                sandbox: "a".into(),
                outcome: PauseOutcome::Paused,
            },
            PauseSandboxOutcome {
                sandbox: "b".into(),
                outcome: PauseOutcome::Resumed,
            },
            PauseSandboxOutcome {
                sandbox: "c".into(),
                outcome: PauseOutcome::NothingToPause,
            },
            PauseSandboxOutcome {
                sandbox: "d".into(),
                outcome: PauseOutcome::NothingToResume,
            },
            PauseSandboxOutcome {
                sandbox: "e".into(),
                outcome: PauseOutcome::WouldNotStop,
            },
            PauseSandboxOutcome {
                sandbox: "f".into(),
                outcome: PauseOutcome::WouldNotStart,
            },
            PauseSandboxOutcome {
                sandbox: "g".into(),
                outcome: PauseOutcome::LeftAsItWas,
            },
        ]),
    };
    let wire = encode_line(&Envelope::new(id, subset_result.clone()));
    assert_eq!(decode_to_device(&wire).unwrap().body, subset_result);

    // Closed vocabularies: unknown `why` or `outcome` is refused, never defaulted.
    let bad_why = br#"{"v":1,"id":"s-2","type":"pause.state","paused":false,"partly":true,"revision":1,"sandboxes":[{"sandbox":"lab","paused":false,"state":"running","why":"invented"}]}"#;
    assert!(decode_to_device(bad_why).is_err());

    let bad_outcome = br#"{"v":1,"id":"r-2","type":"pause.result","of":"p-1","paused":false,"partly":true,"revision":1,"sandboxes":[{"sandbox":"lab","outcome":"invented"}]}"#;
    assert!(decode_to_device(bad_outcome).is_err());
}

#[test]
fn pause_and_resume_refuse_explicit_null_sandboxes() {
    for (raw, expected_id) in [
        (
            br#"{"v":1,"id":"p-null","type":"pause","sandboxes":null}"#.as_slice(),
            "p-null",
        ),
        (
            br#"{"v":1,"id":"r-null","type":"resume","sandboxes":null}"#.as_slice(),
            "r-null",
        ),
    ] {
        let err = decode_from_device(raw).unwrap_err();
        assert!(
            matches!(err, DecodeError::Bad { ref id, .. } if id.as_deref() == Some(expected_id)),
            "expected DecodeError::Bad for {expected_id}, got {err:?}"
        );
    }
}

#[test]
fn held_tasks_sync_v1_messages_and_capability_round_trip() {
    use crate::held_task::{HeldTaskInfo, HeldTaskState};

    assert_eq!(HELD_TASKS_SYNC_V1, "held_tasks.sync.v1");
    assert!(HOST_CAPABILITIES.contains(&HELD_TASKS_SYNC_V1));
    assert!(DEVICE_CAPABILITIES.contains(&Capability::HeldTasksSyncV1));
    assert!(TO_DEVICE_TYPES.contains(&"held_tasks.sync.begin"));
    assert!(TO_DEVICE_TYPES.contains(&"held_tasks.sync.item"));
    assert!(TO_DEVICE_TYPES.contains(&"held_tasks.sync.end"));

    let auth = br#"{"v":1,"id":"a1","type":"auth","device":"d1","sig":"s","capabilities":["held_tasks.sync.v1"]}"#;
    let decoded = decode_from_device(auth).unwrap();
    assert_eq!(
        decoded.body,
        FromDevice::Auth {
            device: "d1".into(),
            sig: "s".into(),
            capabilities: vec![Capability::HeldTasksSyncV1],
        }
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&encode_line(&decoded)).unwrap(),
        serde_json::from_slice::<serde_json::Value>(auth).unwrap()
    );

    // Unknown future capability version in auth reads as Capability::Unknown, never fails decode.
    let future_auth = br#"{"v":1,"id":"a2","type":"auth","device":"d1","sig":"s","capabilities":["held_tasks.sync.v2"]}"#;
    assert_eq!(
        decode_from_device(future_auth).unwrap().body,
        FromDevice::Auth {
            device: "d1".into(),
            sig: "s".into(),
            capabilities: vec![Capability::Unknown],
        }
    );

    let sync_id = MessageId::new("sync-01").unwrap();
    let id = MessageId::new("m-1").unwrap();
    let begin = ToDevice::HeldTasksSyncBegin {
        sync_id: sync_id.clone(),
        scope_version: HELD_TASKS_SYNC_SCOPE_VERSION,
        states: HELD_TASKS_SYNC_STATES.to_vec(),
    };
    let begin_wire = encode_line(&Envelope::new(id.clone(), begin.clone()));
    assert_eq!(decode_to_device(&begin_wire).unwrap().body, begin);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&begin_wire).unwrap(),
        serde_json::json!({
            "v": 1,
            "id": "m-1",
            "type": "held_tasks.sync.begin",
            "sync_id": "sync-01",
            "scope_version": 1,
            "states": ["held", "answered"],
        })
    );

    let card = HeldTaskInfo {
        agent: "lab/main".into(),
        conversation: ConversationId::new("home.lab.main").unwrap(),
        task: HeldTaskId::new("t_1").unwrap(),
        title: "Need decision".into(),
        assignee: None,
        reason: "Waiting".into(),
        last_error: None,
        since: 1_700_000_000,
        resume: "Resume".into(),
        resumable: true,
        ask: None,
        answer: None,
        state: HeldTaskState::Held,
        revision: 3,
    };
    let item = ToDevice::HeldTasksSyncItem {
        sync_id: sync_id.clone(),
        index: 0,
        held_task: card,
    };
    let item_wire = encode_line(&Envelope::new(id.clone(), item.clone()));
    assert_eq!(decode_to_device(&item_wire).unwrap().body, item);

    for (count, complete) in [(1, true), (0, false)] {
        let end = ToDevice::HeldTasksSyncEnd {
            sync_id: sync_id.clone(),
            scope_version: HELD_TASKS_SYNC_SCOPE_VERSION,
            states: HELD_TASKS_SYNC_STATES.to_vec(),
            count,
            complete,
        };
        let end_wire = encode_line(&Envelope::new(id.clone(), end.clone()));
        assert_eq!(decode_to_device(&end_wire).unwrap().body, end);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&end_wire).unwrap(),
            serde_json::json!({
                "v": 1,
                "id": "m-1",
                "type": "held_tasks.sync.end",
                "sync_id": "sync-01",
                "scope_version": 1,
                "states": ["held", "answered"],
                "count": count,
                "complete": complete,
            })
        );
    }

    // Empty or control-char sync_id is refused.
    let bad_sync_id = br#"{"v":1,"id":"m-1","type":"held_tasks.sync.begin","sync_id":"","scope_version":1,"states":["held","answered"]}"#;
    assert!(decode_to_device(bad_sync_id).is_err());
}
