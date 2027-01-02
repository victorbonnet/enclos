//! Held tasks (ADR 0066; `docs/protocol.md`, Held tasks): the
//! cards of a runtime's stopped background work, and the one control, a
//! resume from the host's person, passed live to the plugin and never
//! queued.
use super::*;

#[path = "held_tasks/alerts.rs"]
mod alerts;
#[path = "held_tasks/answers.rs"]
mod answers;
#[path = "held_tasks/reports.rs"]
mod reports;
use std::collections::{HashSet, VecDeque};
use std::sync::Weak;
use std::time::Instant;

use super::super::store::{HeldAlertAdmission, HeldTaskChange, StoredHeldTask};
use enclos_protocol::held_task::{
    AnswerMessage, HeldTask, HeldTaskAnswer, HeldTaskInfo, HeldTaskState, accept,
};
use enclos_protocol::plugin::{ErrorBody, ErrorCode};
use enclos_protocol::{HeldTaskId, HeldTaskRevision};
use sha2::{Digest, Sha256};

/// Resumes in flight, for all agents together.
const MAX_PENDING: usize = 64;
const MAX_COMPLETED: usize = 64;
/// How long a resume waits for the runtime's answer.
const TIMEOUT: Duration = Duration::from_secs(25);

const NOT_READ: &str =
    "The bridge could not read or write its database, so nothing was sent to the agent. Try again.";
const UNCONFIRMED: &str = "The agent may have resumed the task, but did not confirm it. Its card shows what happened after the next sync.";

/// What a device asked: resume `task` of `agent`, at card `revision`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResumeRequest {
    pub agent: String,
    pub task: HeldTaskId,
    pub revision: u64,
}

struct Pending {
    device: String,
    person: String,
    /// The asking device's pairing keys when it asked: its answer goes to
    /// that pairing alone.
    noise_key: Vec<u8>,
    device_key: Vec<u8>,
    connection: String,
    original: MessageId,
    request: ResumeRequest,
    /// The runtime's revision the resume was sent at.
    sent: HeldTaskRevision,
    started: Instant,
    /// The sweep must leave the pending entry in place through dispatch,
    /// even if waiting for the writer uses up its answer deadline.
    dispatching: bool,
}

/// The device that asked for a resume, as it was paired when it asked.
#[derive(Clone, Copy)]
struct Asker<'a> {
    device: &'a str,
    person: &'a str,
    noise_key: &'a [u8],
    device_key: &'a [u8],
}

impl<'a> Asker<'a> {
    fn of(device: &'a Device, person: &'a str) -> Self {
        Asker {
            device: &device.id,
            person,
            noise_key: &device.noise_key,
            device_key: &device.device_key,
        }
    }
}

impl Pending {
    fn asker(&self) -> Asker<'_> {
        Asker {
            device: &self.device,
            person: &self.person,
            noise_key: &self.noise_key,
            device_key: &self.device_key,
        }
    }
}

#[derive(Default)]
pub(super) struct HeldTaskRequests {
    #[cfg(test)]
    before_open: Option<std::sync::Arc<(std::sync::Barrier, std::sync::Barrier)>>,
    #[cfg(test)]
    before_send_failure_finish: Option<std::sync::Arc<(std::sync::Barrier, std::sync::Barrier)>>,
    /// Runs while a quiet fallback check holds its source guards.
    #[cfg(test)]
    holding_fallback_sources: Option<Box<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    report_waiting_for_admission: Option<std::sync::mpsc::Sender<()>>,
    #[cfg(test)]
    disconnect_checkpoint: Option<std::sync::mpsc::Sender<DisconnectProgress>>,
    /// Orders one agent's Resume recheck and write with reports and
    /// connection lifecycle changes, including pending response removal.
    /// Entries without a holder or waiter are pruned on the next lookup.
    admissions: HashMap<String, Weak<Mutex<()>>>,
    /// Each agent's current plugin connection, as `held_task_connected` saw it.
    connections: HashMap<String, String>,
    observations: HashMap<String, HoldObservation>,
    alert_observations: HashMap<String, (Option<String>, String)>,
    reminder_candidates: HashMap<String, HashMap<String, ReminderCandidate>>,
    pending: HashMap<String, Pending>,
    /// Answered resumes, unconfirmed ones included: a device that sends the
    /// same request again gets the same answer, and the runtime is not
    /// asked twice.
    completed: VecDeque<(String, ResumeRequest, ToDevice)>,
    /// Resumes that timed out, by plugin request id: a confirmation that
    /// comes late is still recorded.
    late: VecDeque<(String, Pending)>,
}

/// Test-only: what runs while `held_sync_order` is held.
#[cfg(test)]
pub(super) type HeldSyncHook = Box<dyn FnOnce() + Send>;

/// What `Hub::held_sync_order` guards: the order of every held card's
/// store write and its frames to devices, against `held_tasks.sync.v1`
/// cuts, and the card writes the bridge still owes the store. A write owed
/// is added and removed under this lock, so a cut sees it whenever the
/// store is behind what the runtime did.
#[derive(Default)]
pub(super) struct HeldSyncOrder {
    /// Resumes the runtime confirmed that the bridge could not record yet:
    /// recorded at its next chance, so the card does not read as released.
    pub(super) unrecorded: HashSet<(String, String, HeldTaskRevision)>,
    /// Agents whose channel connected without `held_tasks` and whose cards
    /// could not be expired then: tried again.
    pub(super) expiring: HashSet<String>,
    /// Test-only: runs in a card writer's critical section, after its store
    /// write and before its frames are queued.
    #[cfg(test)]
    pub(super) before_enqueue: Option<HeldSyncHook>,
    /// Test-only: runs in a sync's critical section, once the cut is taken.
    #[cfg(test)]
    pub(super) at_cut: Option<HeldSyncHook>,
}

impl HeldSyncOrder {
    /// Whether the store is behind what the runtime did: a confirmed resume
    /// not recorded, or cards that should have expired.
    pub(super) fn has_pending_store_writes(&self) -> bool {
        !self.unrecorded.is_empty() || !self.expiring.is_empty()
    }
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
enum DisconnectProgress {
    WaitingForDispatch,
    Completed,
}

#[derive(Clone)]
struct ReminderCandidate {
    episode: enclos_protocol::held_task::HoldEpisode,
    first_seen: std::time::Instant,
    recipient: String,
}

const REMINDER_GRACE: std::time::Duration = std::time::Duration::from_secs(15 * 60);
const MAX_REMINDER_DEVICES: usize = 16;
pub(super) const DECISION_PREVIEW: &[u8] =
    br#"{"kind":"held_decision_reminder","text":"A decision is waiting. Open enclos to refresh."}"#;

fn decision_preview(card: &HeldTaskInfo) -> Vec<u8> {
    if held_attachments::needs_warning(card) {
        serde_json::json!({
            "kind": "held_decision_reminder",
            "text": held_attachments::notification(card, "A decision is waiting. Open enclos to refresh."),
        }).to_string().into_bytes()
    } else {
        DECISION_PREVIEW.to_vec()
    }
}

/// What a push for `card` says: the generic decision to a device that takes
/// `quiet` decisions, its title in its conversation to any other.
pub(super) fn ask_preview(card: &StoredHeldTask, quiet: bool) -> Vec<u8> {
    let card = &card.info;
    if quiet {
        return decision_preview(card);
    }
    needs_you::conversation_preview(
        enclos_protocol::open_items::OpenItemKind::HeldTask.as_str(),
        &card.agent,
        card.conversation.as_str(),
        &held_attachments::notification(card, &format!("Needs you: {}", card.title)),
    )
}

#[derive(Clone, Copy)]
pub(super) struct HoldObservation {
    revision: u64,
    observed_at: i64,
    received_at: std::time::Instant,
    invalidated: bool,
    truncated: bool,
}

#[derive(Clone, Copy)]
struct SnapshotReport<'a> {
    hub: &'a Arc<Hub>,
    connection: &'a str,
    generation: u64,
    observation: HoldObservation,
}

impl HoldObservation {
    fn current(self) -> bool {
        self.current_at(now())
    }

    fn current_at(self, host_now: i64) -> bool {
        let fresh_for = super::decision_projection::FRESH_FOR;
        self.observed_at > 0
            && !self.invalidated
            && self.received_at.elapsed() < fresh_for
            && host_now
                .checked_sub(self.observed_at)
                .is_some_and(|age| (0..fresh_for.as_secs() as i64).contains(&age))
    }
}

#[cfg(test)]
impl Hub {
    /// Records a current decision snapshot for `agent`, as its plugin's
    /// `held_task_snapshot` would, so a reminder test can stand in for a
    /// source that keeps reporting (ADR 0096: its source is current).
    pub(in crate::bridge::server) fn observe_hold_snapshot_for_test(
        &self,
        agent: &str,
        person: &str,
        observed_at: i64,
    ) {
        self.decision_projection
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .hold_observations
            .insert(
                agent.to_owned(),
                (
                    person.to_owned(),
                    HoldObservation {
                        revision: 1,
                        observed_at,
                        received_at: Instant::now(),
                        invalidated: false,
                        truncated: false,
                    },
                ),
            );
    }
}

fn continuous(before: HoldObservation, now: HoldObservation) -> bool {
    let Some(elapsed) = now.received_at.checked_duration_since(before.received_at) else {
        return false;
    };
    let Some(source_elapsed) = now
        .observed_at
        .checked_sub(before.observed_at)
        .and_then(|seconds| u64::try_from(seconds).ok())
    else {
        return false;
    };
    !before.invalidated
        && elapsed < super::decision_projection::FRESH_FOR
        && elapsed
            .abs_diff(std::time::Duration::from_secs(source_elapsed))
            .as_secs()
            < 3
}

fn reminder_due(candidate: &ReminderCandidate, observation: HoldObservation) -> bool {
    observation
        .received_at
        .checked_duration_since(candidate.first_seen)
        .is_some_and(|elapsed| elapsed >= REMINDER_GRACE)
        && observation
            .observed_at
            .checked_sub(candidate.episode.started_at)
            .is_some_and(|seconds| seconds >= REMINDER_GRACE.as_secs() as i64)
}

fn failure(of: MessageId, code: ErrorCode, message: impl Into<String>) -> ErrorBody {
    ErrorBody {
        of: Some(of),
        code,
        message: message.into(),
    }
}

/// The plugin request's id: the same for the same device, person and
/// request, so a replay finds it.
fn rpc_id(device: &str, person: &str, request: &MessageId) -> MessageId {
    let bytes = serde_json::to_vec(&(device, person, request.as_str())).expect("strings serialize");
    let digest = Sha256::digest(bytes);
    let suffix: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    MessageId::new(format!("held-{suffix}")).expect("bounded digest")
}

/// Records a resume in the bridge's log: once before it is sent, which
/// must succeed for it to be sent, and once with its outcome. The work
/// runs again, unattended, after the person's tap. Whether it was written.
fn audit(store: &Store, pending: &Pending, outcome: &str) -> bool {
    let reason = format!(
        "{} {} {outcome}",
        pending.request.agent, pending.request.task
    );
    match store.log(
        Some(&pending.device),
        Some(&pending.person),
        "held_task.resume",
        Some(&reason),
    ) {
        Ok(_) => true,
        Err(e) => {
            eprintln!(
                "enclos app: cannot log a held task's resume for {}: {e}",
                pending.request.agent
            );
            false
        }
    }
}

/// Records a held task's answer in the bridge's log (ADR 0073): once
/// before it is taken, which must succeed for it to be taken, then its
/// outcome (`taken`, `conflict`, `not sent`, `unknown`). Whether it was written.
fn log_answer(store: &Store, device: &str, person: &str, entry: &str) -> bool {
    match store.log(Some(device), Some(person), "held_task.answer", Some(entry)) {
        Ok(_) => true,
        Err(e) => {
            eprintln!("enclos app: cannot log a held task's answer ({entry}): {e}");
            false
        }
    }
}

fn code_name(code: ErrorCode) -> String {
    serde_json::to_value(code)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// The whole answer to request `of` of a device that may not read what
/// became of the resume: fixed, with nothing of the card, the runtime or
/// whoever owns the card now.
fn notice(of: &MessageId) -> ToDevice {
    ToDevice::Error(failure(of.clone(), ErrorCode::Unconfirmed, UNCONFIRMED))
}

/// The current card owned by this person, regardless of changes to its revision.
pub(super) fn current_held_task(
    store: &Store,
    person: &str,
    request: &ResumeRequest,
) -> Result<StoredHeldTask, (ErrorCode, String)> {
    let card = store
        .held_task(&request.agent, request.task.as_str())
        .map_err(|e| {
            eprintln!(
                "enclos app: cannot read a held task of {}: {e}",
                request.agent
            );
            (ErrorCode::Internal, NOT_READ.to_owned())
        })?
        // Another person's and an unknown card read the same.
        .filter(|card| card.visible_to(person))
        .ok_or_else(|| (ErrorCode::NotFound, "No such held task.".to_owned()))?;
    // An answered card's task is still held by the runtime: its board and
    // details stay open to the person (ADR 0073). A resume or an answer
    // also needs the card to wait on the person (`waiting`).
    if !matches!(
        card.info.state,
        HeldTaskState::Held | HeldTaskState::Answered
    ) {
        return Err((ErrorCode::Conflict, CHANGED.into()));
    }
    Ok(card)
}

const CHANGED: &str = "The task changed since its card was shown. Refresh before deciding again.";

/// `card`, when it still waits on the person: `held`, not answered.
fn waiting(card: StoredHeldTask) -> Result<StoredHeldTask, (ErrorCode, String)> {
    if card.prior_answer_unresolved {
        return Err((
            ErrorCode::Unconfirmed,
            "The outcome of an earlier answer is unknown. Nothing new was sent.".into(),
        ));
    }
    if card.info.state == HeldTaskState::Held {
        Ok(card)
    } else {
        Err((ErrorCode::Conflict, CHANGED.into()))
    }
}

impl Hub {
    /// Records the resumes the runtime confirmed and the bridge could not
    /// record then, those of `agent` or of every agent.
    fn record_unrecorded(&self, store: &Store, agent: Option<&str>) {
        let waiting: Vec<_> = self
            .held_sync_order
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .unrecorded
            .iter()
            .filter(|(a, _, _)| agent.is_none_or(|agent| a == agent))
            .cloned()
            .collect();
        for key in waiting {
            let (agent, task, sent) = &key;
            let agent_served = self.serves(agent);
            let mut order = self
                .held_sync_order
                .lock()
                .unwrap_or_else(crate::bridge::poisoned);
            if !order.unrecorded.contains(&key) {
                // Recorded meanwhile by another sweep or report.
                continue;
            }
            match store.resume_held_task(agent, task, sent) {
                Ok(change) => {
                    // Owed no longer, in the same critical section as the
                    // write: a cut never sees the write without this.
                    order.unrecorded.remove(&key);
                    self.publish_held_ordered(
                        store,
                        change.into_iter().collect(),
                        order,
                        agent_served,
                    );
                }
                Err(e) => {
                    drop(order);
                    eprintln!("enclos app: {agent}'s resumed task {task} is not recorded yet: {e}")
                }
            }
        }
    }

    /// Sends each changed card, then its history message, to the paired
    /// devices of the person whose Home it is in, while holding
    /// `held_sync_order` across the device outbox enqueue so `held_tasks.sync.v1`
    /// snapshot cuts observe a gap-free total order.
    fn publish_held_ordered(
        &self,
        store: &Store,
        changes: Vec<HeldTaskChange>,
        order: std::sync::MutexGuard<'_, HeldSyncOrder>,
        agent_served: bool,
    ) {
        self.publish_held_report_ordered(store, changes, None, order, agent_served);
    }

    fn publish_held_report_ordered(
        &self,
        store: &Store,
        changes: Vec<HeldTaskChange>,
        source: Option<SnapshotReport<'_>>,
        #[cfg_attr(not(test), allow(unused_mut))] mut order: std::sync::MutexGuard<
            '_,
            HeldSyncOrder,
        >,
        agent_served: bool,
    ) {
        #[cfg(test)]
        if !changes.is_empty()
            && let Some(hook) = order.before_enqueue.take()
        {
            hook();
        }
        if changes.is_empty() {
            drop(order);
            return;
        }
        let paired = match store.devices() {
            Ok(paired) => paired,
            Err(e) => {
                drop(order);
                // Stored: the devices learn it at their next sync.
                eprintln!(
                    "enclos app: held tasks changed, but the paired devices could not be read: {e}"
                );
                return;
            }
        };
        let host = store.host_person().ok().flatten();
        let owners: std::collections::HashSet<_> =
            changes.iter().map(|c| c.card.owner.clone()).collect();
        let mut visible_changes = Vec::with_capacity(changes.len());
        for change in changes {
            let owner = change.card.owner.clone();
            if !change.card.visible_to(&owner) {
                continue;
            }
            if change.card.decision_owner.is_some()
                && (!agent_served || host.as_deref() != Some(&owner))
            {
                continue;
            }
            let mut frames = vec![ToDevice::HeldTask {
                held_task: change.card.info.clone(),
            }];
            if let Some(message) = change.message.clone() {
                match message_frame(store, message) {
                    Ok(frame) => frames.push(frame),
                    Err(e) => eprintln!("enclos app: a held task's message could not be read: {e}"),
                }
            }
            frames.retain(|frame| {
                let fits = fits_device(frame);
                if !fits {
                    eprintln!(
                        "enclos app: a held task's frame is too large for a device: not sent"
                    );
                }
                fits
            });
            let devices = self.devices.lock().unwrap_or_else(crate::bridge::poisoned);
            for (device, (person, sender, _)) in devices.iter() {
                if *person == owner && paired.iter().any(|d| d.id == *device && d.person == owner) {
                    for frame in &frames {
                        let _ = sender.send(frame.clone());
                    }
                }
            }
            drop(devices);
            visible_changes.push(change);
        }
        drop(order);
        for change in visible_changes {
            if change.card.info.state != HeldTaskState::Held
                || change
                    .card
                    .decision_owner
                    .is_some_and(|owner| owner != enclos_protocol::held_task::DecisionOwner::Person)
            {
                continue;
            }
            let Some(message) = change.message.as_ref().filter(|m| m.kind == "notify") else {
                self.held_told(store, &change.card, false);
                continue;
            };
            let sending = self.alert_held(store, &paired, &change.card, message.seq);
            if change.quiet_fallback
                && let Some(source) = source
                && let Some(sending) = sending
            {
                self.push_held_fallback(store, &paired, &change.card, message.seq, source, sending);
            }
        }
        for owner in owners {
            self.publish_open_items(store, &owner);
        }
    }

    /// The current held card, if this device may act on it at its reviewed revision.
    pub(super) fn held_task_authority(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        request: &ResumeRequest,
    ) -> Result<StoredHeldTask, (ErrorCode, String)> {
        self.host_authority(store, device, person)?;
        let card = current_held_task(store, person, request)?;
        if card.info.revision != request.revision {
            return Err((
                ErrorCode::Conflict,
                "The task changed since its card was shown. Refresh before deciding again.".into(),
            ));
        }
        Ok(card)
    }

    /// A device's `held_task.resume`. `Err` is the answer to send now,
    /// with nothing sent to the plugin; `Ok` once the plugin was sent the
    /// resume (its answer comes later) or a replay was answered.
    pub(super) fn held_task_resume(
        self: &Arc<Self>,
        store: &Store,
        device: &Device,
        person: &str,
        original: MessageId,
        request: ResumeRequest,
    ) -> Result<(), ErrorBody> {
        let rpc = rpc_id(&device.id, person, &original);
        let card = {
            let requests = self
                .held_tasks
                .lock()
                .unwrap_or_else(crate::bridge::poisoned);
            if let Some(answer) = self.replayed(&requests, &rpc, &request, &original)? {
                drop(requests);
                let asker = Asker::of(device, person);
                self.deliver_held_device(store, &asker, &request, &original, answer);
                return Ok(());
            }
            if requests.pending.contains_key(rpc.as_str()) {
                return Ok(());
            }
            self.held_task_authority(store, device, person, &request)
                .and_then(waiting)
                .map_err(|(code, why)| failure(original.clone(), code, why))?
        };
        // Said only to whoever may resume the card as it is, and before the
        // channel is opened: the runtime is not asked.
        if card.decision_owner.is_some()
            && !store.quiet_decisions(&device.id).is_ok_and(|quiet| !quiet)
        {
            return Err(failure(
                original,
                ErrorCode::Unsupported,
                "Resume is unavailable for decision snapshots.",
            ));
        }
        if !card.info.resumable {
            return Err(failure(
                original,
                ErrorCode::Unsupported,
                "This task cannot be resumed from the app. Nothing was sent.",
            ));
        }
        #[cfg(test)]
        {
            let checkpoint = self
                .held_tasks
                .lock()
                .unwrap_or_else(crate::bridge::poisoned)
                .before_open
                .take();
            if let Some(checkpoint) = checkpoint {
                checkpoint.0.wait();
                checkpoint.1.wait();
            }
        }
        let requester = Person::new(person)
            .map_err(|e| failure(original.clone(), ErrorCode::BadMessage, e.to_string()))?;
        // Opened if it is not: a resume is live, but the connection may
        // simply not be open yet.
        let opened = self.plugin(&request.agent);
        // Opening itself publishes a connection under this fence. Take the
        // fence only after opening, and sample the writer and connection
        // while a replacement cannot publish a new connection id.
        let admission = self.held_task_admission(&request.agent);
        let fence = admission.lock().unwrap_or_else(crate::bridge::poisoned);
        let found = {
            let plugins = self.plugins.lock().unwrap_or_else(crate::bridge::poisoned);
            plugins.get(&request.agent).map(|plugin| {
                (
                    Arc::clone(&plugin.out),
                    plugin.capabilities.contains(&Capability::HeldTasks),
                )
            })
        };
        let out = match found {
            Some((out, true)) => out,
            Some((_, false)) => {
                return Err(failure(
                    original,
                    ErrorCode::Unsupported,
                    "The agent's channel does not report held tasks. Nothing was sent.",
                ));
            }
            None => {
                let why = opened.err().unwrap_or_else(|| "it closed".into());
                return Err(failure(
                    original,
                    ErrorCode::AgentUnavailable,
                    format!("The agent's channel cannot be reached ({why}). Nothing was sent."),
                ));
            }
        };
        let mut requests = self
            .held_tasks
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        // Another device thread may have claimed the same id meanwhile.
        if let Some(answer) = self.replayed(&requests, &rpc, &request, &original)? {
            drop(requests);
            drop(fence);
            let asker = Asker::of(device, person);
            self.deliver_held_device(store, &asker, &request, &original, answer);
            return Ok(());
        }
        if requests.pending.contains_key(rpc.as_str()) {
            return Ok(());
        }
        if requests.pending.len() >= MAX_PENDING {
            return Err(failure(
                original,
                ErrorCode::AgentUnavailable,
                "Too many resumes are in progress. Nothing was sent; try again shortly.",
            ));
        }
        let connection = requests
            .connections
            .get(&request.agent)
            .cloned()
            .ok_or_else(|| {
                failure(
                    original.clone(),
                    ErrorCode::AgentUnavailable,
                    "The agent's channel is disconnected. Nothing was sent.",
                )
            })?;
        // Opening a channel may have taken time. Read authority again under
        // the agent's fence and keep it through the audit and frame write.
        // A report stored before the recheck can revoke the Resume. A report
        // that arrives after admission waits until the write finishes.
        let card = self
            .held_task_authority(store, device, person, &request)
            .and_then(waiting)
            .map_err(|(code, why)| failure(original.clone(), code, why))?;
        if card.decision_owner.is_some()
            && !store.quiet_decisions(&device.id).is_ok_and(|quiet| !quiet)
        {
            return Err(failure(
                original,
                ErrorCode::Unsupported,
                "Resume is unavailable for decision snapshots.",
            ));
        }
        if !card.info.resumable {
            return Err(failure(
                original,
                ErrorCode::Unsupported,
                "This task cannot be resumed from the app. Nothing was sent.",
            ));
        }
        let pending = Pending {
            device: device.id.clone(),
            person: person.into(),
            noise_key: device.noise_key.clone(),
            device_key: device.device_key.clone(),
            connection,
            original: original.clone(),
            request: request.clone(),
            sent: card.runtime_revision.clone(),
            started: Instant::now(),
            dispatching: true,
        };
        // No resume the log cannot name: the runtime would change with no
        // record of who asked.
        if !audit(store, &pending, "requested") {
            return Err(failure(original, ErrorCode::Internal, NOT_READ));
        }
        requests.pending.insert(rpc.to_string(), pending);
        drop(requests);
        let sent = out
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .writer
            .send_with_id(
                rpc.clone(),
                FromBridge::HeldTaskResume {
                    task: request.task.clone(),
                    revision: card.runtime_revision,
                    person: requester,
                    device: device.id.clone(),
                },
            );
        if sent.is_ok()
            && let Some(pending) = self
                .held_tasks
                .lock()
                .unwrap_or_else(crate::bridge::poisoned)
                .pending
                .get_mut(rpc.as_str())
                .filter(|pending| pending.request.agent == request.agent)
        {
            pending.dispatching = false;
        }
        let failed = sent.err().and_then(|error| {
            self.take_pending(&request.agent, None, &rpc)
                .map(|(key, pending)| (error, key, pending))
        });
        drop(fence);
        if let Some((e, key, pending)) = failed {
            audit(store, &pending, "unknown: not sent");
            let answer = ToDevice::Error(failure(
                original,
                ErrorCode::Unconfirmed,
                format!("{e}. {UNCONFIRMED}"),
            ));
            #[cfg(test)]
            {
                let checkpoint = self
                    .held_tasks
                    .lock()
                    .unwrap_or_else(crate::bridge::poisoned)
                    .before_send_failure_finish
                    .take();
                if let Some(checkpoint) = checkpoint {
                    checkpoint.0.wait();
                    checkpoint.1.wait();
                }
            }
            self.finish(store, key, &pending, answer);
        }
        Ok(())
    }

    /// The answer kept for a device that sends request `original` again:
    /// `Err(conflict)` when the same id names another resume.
    fn replayed(
        &self,
        requests: &HeldTaskRequests,
        rpc: &MessageId,
        request: &ResumeRequest,
        original: &MessageId,
    ) -> Result<Option<ToDevice>, ErrorBody> {
        let other = || {
            failure(
                original.clone(),
                ErrorCode::Conflict,
                "This request id names another resume.",
            )
        };
        if let Some(pending) = requests.pending.get(rpc.as_str())
            && pending.request != *request
        {
            return Err(other());
        }
        match requests
            .completed
            .iter()
            .find(|(key, _, _)| key == rpc.as_str())
        {
            Some((_, done, _)) if done != request => Err(other()),
            Some((_, _, answer)) => Ok(Some(answer.clone())),
            None => Ok(None),
        }
    }

    /// What the device that asked may be sent of a resume's answer to its
    /// request `original`: nothing when the device is no longer paired to
    /// its person with the keys it asked with; all of it while its person
    /// is the host's and the card still theirs; otherwise, or when any of
    /// these cannot be read, only the fixed [`notice`].
    fn vetted(
        &self,
        store: &Store,
        asker: &Asker,
        request: &ResumeRequest,
        original: &MessageId,
        answer: ToDevice,
    ) -> Option<ToDevice> {
        let Asker {
            device,
            person,
            noise_key,
            device_key,
        } = *asker;
        match store.device(device) {
            Ok(paired) => {
                if !paired.is_some_and(|d| {
                    d.person == person && d.noise_key == noise_key && d.device_key == device_key
                }) {
                    return None;
                }
            }
            // The connection it asked on, which the bridge authenticated and
            // checks again before it sends anything, may still be told the
            // outcome is not confirmed, never what it was.
            Err(e) => {
                eprintln!("enclos app: cannot read the paired devices to answer {device}: {e}");
                return Some(notice(original));
            }
        }
        let host = match store.host_person() {
            Ok(host) => host.as_deref() == Some(person),
            Err(e) => {
                eprintln!("enclos app: cannot read the host's person to answer {device}: {e}");
                false
            }
        };
        let theirs = host
            && match store.held_task(&request.agent, request.task.as_str()) {
                Ok(card) => card.is_some_and(|card| card.owner == person),
                Err(e) => {
                    eprintln!(
                        "enclos app: cannot read a held task of {} to answer {device}: {e}",
                        request.agent
                    );
                    false
                }
            };
        Some(if theirs { answer } else { notice(original) })
    }

    /// Sends what [`Self::vetted`] allows of a resume's answer to the
    /// device that asked, on its live connection, if it has one.
    fn deliver_held_device(
        &self,
        store: &Store,
        asker: &Asker,
        request: &ResumeRequest,
        original: &MessageId,
        answer: ToDevice,
    ) {
        if let Some(answer) = self.vetted(store, asker, request, original, answer) {
            self.send_held_answer(store, asker.device, asker.person, answer);
        }
    }

    /// Queues a resume's answer for the device that asked. A
    /// `held_task.result` carries the card as the store holds it now, read
    /// and queued under `held_sync_order`: the card it was answered with
    /// may be older than frames already queued (a replay, or a change after
    /// the resume was recorded), and would reach a `held_tasks.sync.v1`
    /// device after a snapshot that already had a newer one. A card no
    /// longer the person's reads as the fixed notice, as [`Self::vetted`]
    /// would have answered.
    fn send_held_answer(&self, store: &Store, device: &str, person: &str, answer: ToDevice) {
        let order = self
            .held_sync_order
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        let answer = match answer {
            ToDevice::HeldTaskResult { of, held_task } => {
                match store.held_task(&held_task.agent, held_task.task.as_str()) {
                    Ok(Some(current)) if current.owner == person => ToDevice::HeldTaskResult {
                        of,
                        held_task: current.info,
                    },
                    Ok(_) => notice(&of),
                    Err(e) => {
                        eprintln!(
                            "enclos app: cannot read a held task of {} to answer {device}: {e}",
                            held_task.agent
                        );
                        notice(&of)
                    }
                }
            }
            answer => answer,
        };
        self.send_held_device(device, person, answer);
        drop(order);
    }

    fn send_held_device(&self, device: &str, person: &str, answer: ToDevice) {
        if let Some((owner, sender, _)) = self
            .devices
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .get(device)
            && owner == person
        {
            let _ = sender.send(answer);
        }
    }

    /// Ends `pending` with `answer`: what may be sent of it is kept as the
    /// answer to a replay, the notice alone when nothing may, then sent.
    fn finish(&self, store: &Store, key: String, pending: &Pending, answer: ToDevice) {
        let vetted = self.vetted(
            store,
            &pending.asker(),
            &pending.request,
            &pending.original,
            answer,
        );
        let kept = vetted.clone().unwrap_or_else(|| notice(&pending.original));
        self.complete(key, pending, &kept);
        if let Some(answer) = vetted {
            self.send_held_answer(store, &pending.device, &pending.person, answer);
        }
    }

    /// Takes the pending resume `of` names, if it was sent to `agent` (on
    /// `connection`, when given). The caller holds the agent's fence.
    fn take_pending(
        &self,
        agent: &str,
        connection: Option<&str>,
        of: &MessageId,
    ) -> Option<(String, Pending)> {
        let mut requests = self
            .held_tasks
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        let ours = requests.pending.get(of.as_str()).is_some_and(|p| {
            p.request.agent == agent && connection.is_none_or(|c| p.connection == c)
        });
        if !ours {
            return None;
        }
        let pending = requests.pending.remove(of.as_str())?;
        Some((of.to_string(), pending))
    }

    fn complete(&self, key: String, pending: &Pending, answer: &ToDevice) {
        let mut requests = self
            .held_tasks
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        requests
            .completed
            .push_back((key, pending.request.clone(), answer.clone()));
        while requests.completed.len() > MAX_COMPLETED {
            requests.completed.pop_front();
        }
    }

    /// Records a resume the runtime confirmed: the card, `resumed`, and
    /// its line to the person's devices. The card as the devices should
    /// read it, `None` when it cannot be read. When the store cannot be
    /// written, the resume is remembered and recorded at the next chance,
    /// and `None` meanwhile: the asking device is told the outcome is not
    /// confirmed, and its card shows the resume once it is recorded.
    fn record_resume(&self, store: &Store, agent: &str, pending: &Pending) -> Option<HeldTaskInfo> {
        let task = pending.request.task.as_str();
        let agent_served = self.serves(agent);
        let order = self
            .held_sync_order
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        match store.resume_held_task(agent, task, &pending.sent) {
            // Sent to its owner's devices, whoever that is now; the asking
            // person reads it only if it is still theirs.
            Ok(Some(change)) => {
                let card = (change.card.owner == pending.person).then(|| change.card.info.clone());
                self.publish_held_ordered(store, vec![change], order, agent_served);
                card
            }
            // Resumed already, or held again since: the card as it is, if
            // it is still the asking person's.
            Ok(None) => {
                let card = store
                    .held_task(agent, task)
                    .ok()
                    .flatten()
                    .filter(|c| c.owner == pending.person)
                    .map(|c| c.info);
                drop(order);
                card
            }
            // Owed to the store, in the same critical section as the failed
            // write, so a `held_tasks.sync.v1` cut taken after it is never
            // complete. No card: one read as resumed would carry a revision
            // the store never gave it, which the recorded card reuses.
            Err(e) => {
                let mut order = order;
                order
                    .unrecorded
                    .insert((agent.into(), task.into(), pending.sent.clone()));
                drop(order);
                eprintln!(
                    "enclos app: {agent}'s resumed task {task} could not be recorded yet: {e}"
                );
                None
            }
        }
    }

    /// The plugin's `held_task.resumed`: the runtime resumed the task.
    pub(super) fn held_task_resumed(
        &self,
        store: &Store,
        agent: &str,
        connection: &str,
        of: &MessageId,
    ) {
        let taken = {
            let admission = self.held_task_admission(agent);
            let _fence = admission.lock().unwrap_or_else(crate::bridge::poisoned);
            self.take_pending(agent, Some(connection), of)
        };
        let Some((key, pending)) = taken else {
            self.late_resumed(store, agent, connection, of);
            return;
        };
        audit(store, &pending, "confirmed");
        let answer = match self.record_resume(store, agent, &pending) {
            Some(held_task) => ToDevice::HeldTaskResult {
                of: pending.original.clone(),
                held_task,
            },
            None => notice(&pending.original),
        };
        self.finish(store, key, &pending, answer);
    }

    /// A confirmation that came after the resume timed out: the device was
    /// told `unconfirmed`; the card and the log still say what happened.
    fn late_resumed(&self, store: &Store, agent: &str, connection: &str, of: &MessageId) {
        let late = {
            let mut requests = self
                .held_tasks
                .lock()
                .unwrap_or_else(crate::bridge::poisoned);
            let found = requests.late.iter().position(|(key, p)| {
                key == of.as_str() && p.request.agent == agent && p.connection == connection
            });
            found.and_then(|n| requests.late.remove(n))
        };
        let Some((_, pending)) = late else { return };
        eprintln!(
            "enclos app: {agent} confirmed the resume of {} after it timed out",
            pending.request.task
        );
        audit(store, &pending, "confirmed late");
        self.record_resume(store, agent, &pending);
    }

    /// A plugin's `error` naming a resume: passed on to the device with its
    /// code, its message bounded. Whether it named one.
    pub(super) fn held_task_error(
        &self,
        store: &Store,
        agent: &str,
        connection: &str,
        error: &ErrorBody,
    ) -> bool {
        let Some(of) = &error.of else { return false };
        let taken = {
            let admission = self.held_task_admission(agent);
            let _fence = admission.lock().unwrap_or_else(crate::bridge::poisoned);
            self.take_pending(agent, Some(connection), of)
        };
        let Some((key, pending)) = taken else {
            return false;
        };
        audit(
            store,
            &pending,
            &format!("answered {}", code_name(error.code)),
        );
        let answer = ToDevice::Error(ErrorBody {
            of: Some(pending.original.clone()),
            code: error.code,
            message: error.message.chars().take(1000).collect(),
        });
        self.finish(store, key, &pending, answer);
        true
    }

    /// Ends `pending` as unconfirmed: logged, kept as the answer to a
    /// replay, and told to the device.
    fn unconfirmed(&self, store: &Store, key: String, pending: &Pending, outcome: &str, why: &str) {
        audit(store, pending, outcome);
        let answer = ToDevice::Error(failure(
            pending.original.clone(),
            ErrorCode::Unconfirmed,
            format!("{why} {UNCONFIRMED}"),
        ));
        self.finish(store, key, pending, answer);
    }

    /// The agent's channel closed: a resume sent on it may have run.
    pub(super) fn held_task_disconnected(&self, store: &Store, agent: &str, connection: &str) {
        // A read-side EOF can leave the writer usable. Keep the pending
        // entry until dispatch (including send-failure cleanup) has ended.
        let admission = self.held_task_admission(agent);
        #[cfg(test)]
        let mut checkpoint = self.held_tasks.lock().unwrap().disconnect_checkpoint.take();
        #[cfg(test)]
        if matches!(
            admission.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ) && let Some(checkpoint) = checkpoint.take()
        {
            let _ = checkpoint.send(DisconnectProgress::WaitingForDispatch);
        }
        let _fence = admission.lock().unwrap_or_else(crate::bridge::poisoned);
        let mut requests = self
            .held_tasks
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        let disconnected = requests
            .connections
            .get(agent)
            .is_some_and(|c| c == connection);
        let had_snapshot = disconnected && requests.observations.contains_key(agent);
        if disconnected {
            requests.connections.remove(agent);
            self.stale_hold_snapshot(&mut requests, agent);
        }
        let keys: Vec<_> = requests
            .pending
            .iter()
            .filter(|(_, p)| p.request.agent == agent && p.connection == connection)
            .map(|(k, _)| k.clone())
            .collect();
        let pending: Vec<_> = keys
            .into_iter()
            .filter_map(|k| requests.pending.remove(&k).map(|p| (k, p)))
            .collect();
        drop(requests);
        if had_snapshot && let Ok(Some(person)) = store.host_person() {
            self.publish_open_items(store, &person);
        }
        for (key, p) in pending {
            self.unconfirmed(
                store,
                key,
                &p,
                "unknown: disconnected",
                "The agent disconnected.",
            );
        }
        #[cfg(test)]
        if let Some(checkpoint) = checkpoint {
            let _ = checkpoint.send(DisconnectProgress::Completed);
        }
    }

    /// Every second: ends the resumes the runtime left unanswered, and
    /// tries again what could not be done when it should have been
    /// (expiring an agent's cards, recording a confirmed resume).
    pub(super) fn expire_held_resumes(&self, store: &Store) {
        let mut requests = self
            .held_tasks
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        let keys: Vec<_> = requests
            .pending
            .iter()
            .filter(|(_, p)| !p.dispatching && p.started.elapsed() >= TIMEOUT)
            .map(|(k, _)| k.clone())
            .collect();
        let pending: Vec<_> = keys
            .into_iter()
            .filter_map(|k| requests.pending.remove(&k).map(|p| (k, p)))
            .collect();
        drop(requests);
        let (expiring, unrecorded) = {
            let order = self
                .held_sync_order
                .lock()
                .unwrap_or_else(crate::bridge::poisoned);
            let expiring: Vec<String> = order.expiring.iter().cloned().collect();
            (expiring, !order.unrecorded.is_empty())
        };
        for (key, p) in pending {
            self.unconfirmed(
                store,
                key.clone(),
                &p,
                "unknown: timed out",
                "The agent did not answer in time.",
            );
            let mut requests = self
                .held_tasks
                .lock()
                .unwrap_or_else(crate::bridge::poisoned);
            requests.late.push_back((key, p));
            while requests.late.len() > MAX_COMPLETED {
                requests.late.pop_front();
            }
        }
        for agent in expiring {
            self.expire_held(store, &agent);
        }
        if unrecorded {
            self.record_unrecorded(store, None);
        }
    }
}

fn reminder_matches(card: &StoredHeldTask, person: &str, candidate: &ReminderCandidate) -> bool {
    use enclos_protocol::held_task::DecisionOwner;
    !card.prior_answer_unresolved
        && candidate.recipient == person
        && card.visible_to(person)
        && card.info.state == HeldTaskState::Held
        && card.decision_owner == Some(DecisionOwner::Person)
        && card.episode.as_ref() == Some(&candidate.episode)
}

/// Answers a plugin's `held_tasks`: `ack` once stored, or the `error` that
/// says why not. The plugin keeps no copy; its next report replaces it.
pub(super) fn acknowledge_report(
    writer: &mut PluginWriter,
    id: &MessageId,
    result: Result<(), (ErrorCode, String)>,
) {
    let answer = match result {
        Ok(()) => FromBridge::Ack { of: id.clone() },
        Err((code, message)) => FromBridge::Error(ErrorBody {
            of: Some(id.clone()),
            code,
            message,
        }),
    };
    let _ = writer.send(answer);
}

#[cfg(test)]
mod tests {
    use super::*;
    use enclos_protocol::held_task::HeldTaskInfo;
    use enclos_protocol::plugin::{decode_from_bridge, decode_from_plugin};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};

    const OWNER: &str = "owner@example.com";
    const GUEST: &str = "guest@example.com";
    const AGENT: &str = "lab/main";

    fn device(id: &str, person: &str) -> Device {
        Device {
            id: id.into(),
            name: id.into(),
            person: person.into(),
            noise_key: id.as_bytes().to_vec(),
            device_key: vec![],
            push_key: vec![],
            push_token: None,
            paired: now(),
            seen: None,
            node: None,
        }
    }

    fn test_hub(dir: &std::path::Path) -> Arc<Hub> {
        Arc::new(Hub::new(
            Transport::Tailscale,
            Arc::new(|_: &str| Err("no transport in this test".to_owned())),
            dir.join("app.db"),
            crate::layout::Layout::at(dir.join("enclos")),
            vec![],
            vec![AgentEndpoint {
                name: AGENT.into(),
                runtime: "hermes".into(),
                socket: dir.join("plugin.sock"),
                token: "secret".into(),
            }],
            Some(OWNER.into()),
            SILENCE,
        ))
    }

    fn fixture() -> (
        tempfile::TempDir,
        Arc<Hub>,
        Store,
        Device,
        Receiver<ToDevice>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let hub = test_hub(dir.path());
        let store = hub.store().unwrap();
        let phone = device("phone", OWNER);
        store.add_device(&phone).unwrap();
        store.ensure_home(AGENT, OWNER, true).unwrap();
        let (tx, rx) = channel();
        hub.devices
            .lock()
            .unwrap()
            .insert(phone.id.clone(), (OWNER.into(), tx.into(), 1));
        (dir, hub, store, phone, rx)
    }

    fn task(id: &str) -> HeldTask {
        HeldTask {
            task: HeldTaskId::new(id).unwrap(),
            title: format!("Task {id}"),
            assignee: None,
            reason: "Gave up after 3 failures".into(),
            last_error: None,
            since: 1_763_000_000,
            revision: HeldTaskRevision::new("e:7").unwrap(),
            resume: "Runs it again with a fresh retry budget.".into(),
            resumable: true,
            waits_on: enclos_protocol::held_task::WaitsOn::Person,
            decision_owner: None,
            episode: None,
            ask: None,
        }
    }

    /// A plugin on the agent's socket that announces `capabilities`: what
    /// the bridge sends it comes on the receiver; the stream writes to it.
    fn fake_plugin(
        hub: &Arc<Hub>,
        capabilities: Vec<Capability>,
    ) -> (UnixStream, Receiver<Envelope<FromBridge>>) {
        fake_plugin_for(hub, AGENT, capabilities)
    }

    fn fake_plugin_for(
        hub: &Arc<Hub>,
        agent: &str,
        capabilities: Vec<Capability>,
    ) -> (UnixStream, Receiver<Envelope<FromBridge>>) {
        let agents = hub.agents();
        let endpoint = agents
            .iter()
            .find(|endpoint| endpoint.name == agent)
            .unwrap();
        let listener = UnixListener::bind(&endpoint.socket).unwrap();
        connect_fake_plugin(hub, agent, &listener, capabilities)
    }

    fn connect_fake_plugin(
        hub: &Arc<Hub>,
        agent: &str,
        listener: &UnixListener,
        capabilities: Vec<Capability>,
    ) -> (UnixStream, Receiver<Envelope<FromBridge>>) {
        let listener = listener.try_clone().unwrap();
        let name = agent.split_once('/').unwrap().1.to_owned();
        let (frames, received) = channel();
        let accepted = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = Vec::new();
            reader.read_until(b'\n', &mut line).unwrap();
            writer
                .write_all(&encode_line(&Envelope::new(
                    MessageId::new("hello").unwrap(),
                    FromPlugin::Hello {
                        runtime: "hermes".into(),
                        agent: name,
                        capabilities,
                    },
                )))
                .unwrap();
            std::thread::spawn(move || {
                loop {
                    line.clear();
                    match reader.read_until(b'\n', &mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    if let Ok(frame) = decode_from_bridge(&line) {
                        let _ = frames.send(frame);
                    }
                }
            });
            writer
        });
        hub.plugin(agent).unwrap();
        (accepted.join().unwrap(), received)
    }

    fn say(writer: &mut UnixStream, id: &str, body: FromPlugin) {
        writer
            .write_all(&encode_line(&Envelope::new(
                MessageId::new(id).unwrap(),
                body,
            )))
            .unwrap();
    }

    #[test]
    fn unsupported_source_pushes_to_both_devices_and_quiet_resume_stays_unavailable() {
        use enclos_protocol::held_task::{DecisionOwner, HoldSnapshot};
        let (_dir, mut hub, store, legacy, _) = fixture();
        use base64::Engine as _;
        use enclos_protocol::preview::{PushFields, open};
        let mut quiet = device("quiet", OWNER);
        quiet.push_key = crate::ids::random_bytes(32).unwrap();
        assert_eq!(quiet.push_key.len(), 32);
        let mut guest = device("guest", GUEST);
        guest.push_key = quiet.push_key.clone();
        guest.push_key[0] ^= 1;
        assert_eq!(guest.push_key.len(), 32);
        assert_ne!(quiet.push_key, guest.push_key);
        store.add_device(&guest).unwrap();
        store.set_quiet_decisions(&guest.id, true).unwrap();
        store.add_device(&quiet).unwrap();
        for device in [&legacy, &quiet, &guest] {
            store.set_push_token(&device.id, "synthetic-token").unwrap();
        }
        let (pusher, jobs) = crate::bridge::push::Pusher::queued();
        Arc::get_mut(&mut hub).unwrap().push = Some((pusher, "synthetic-host".into()));
        hub.devices.lock().unwrap().clear();
        let (mut plugin, replies) = fake_plugin(
            &hub,
            vec![Capability::HeldTasks, Capability::HeldTaskDecisions],
        );
        let unknown = task("unknown");
        say(
            &mut plugin,
            "unknown-snapshot",
            FromPlugin::HeldTaskSnapshot(HoldSnapshot {
                revision: 1,
                observed_at: now(),
                truncated: false,
                tasks: vec![unknown.clone()],
            }),
        );
        assert!(matches!(
            plugin_frame(&replies).body,
            FromBridge::Ack { .. }
        ));
        assert!(jobs.try_recv().is_err());
        store.set_quiet_decisions(&quiet.id, true).unwrap();
        let mut person = task("person");
        person.decision_owner = Some(DecisionOwner::Person);
        say(
            &mut plugin,
            "person-snapshot",
            FromPlugin::HeldTaskSnapshot(HoldSnapshot {
                revision: 2,
                observed_at: now(),
                truncated: false,
                tasks: vec![person, unknown],
            }),
        );
        assert!(matches!(
            plugin_frame(&replies).body,
            FromBridge::Ack { .. }
        ));
        let legacy_job = jobs.try_recv().unwrap();
        assert_eq!(legacy_job.device, legacy.id);
        let legacy_preview: serde_json::Value =
            serde_json::from_slice(&legacy_job.preview).unwrap();
        assert_eq!(legacy_preview["text"], "Needs you: Task person");
        let fallback = jobs.try_recv().expect("quiet device fallback");
        assert_eq!(fallback.device, quiet.id);
        let payload = crate::bridge::push::payload("synthetic-host", &fallback).unwrap();
        let fields = PushFields {
            host: "synthetic-host",
            seq: fallback.seq,
        };
        let sealed = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&payload.preview)
            .unwrap();
        assert_eq!(
            open(&quiet.push_key, &fields, &sealed).unwrap(),
            DECISION_PREVIEW
        );
        assert!(open(&guest.push_key, &fields, &sealed).is_err());
        assert!(jobs.try_recv().is_err());
        let check = fallback.decision_is_current.unwrap();
        assert!(check());
        store.set_quiet_decisions(&quiet.id, false).unwrap();
        assert!(!check());
        store.set_quiet_decisions(&quiet.id, true).unwrap();
        store
            .set_push_token(&quiet.id, "replacement-token")
            .unwrap();
        assert!(!check());
        store.set_push_token(&quiet.id, "synthetic-token").unwrap();
        assert!(check());
        let id = MessageId::new("request").unwrap();
        assert!(matches!(
            hub.held_task_status(&store, &quiet, OWNER, id.clone(), AGENT.into()),
            ToDevice::HeldTaskStatus { resume: false, .. }
        ));
        assert_eq!(
            hub.held_task_resume(&store, &quiet, OWNER, id.clone(), resume("person", 0))
                .unwrap_err()
                .code,
            ErrorCode::Unsupported
        );
        assert!(replies.try_recv().is_err());
        hub.held_task_resume(&store, &legacy, OWNER, id, resume("person", 0))
            .unwrap();
        assert!(matches!(
            plugin_frame(&replies).body,
            FromBridge::HeldTaskResume { .. }
        ));
        say(
            &mut plugin,
            "released",
            FromPlugin::HeldTaskSnapshot(HoldSnapshot {
                revision: 3,
                observed_at: now(),
                truncated: false,
                tasks: vec![],
            }),
        );
        assert!(matches!(
            plugin_frame(&replies).body,
            FromBridge::Ack { .. }
        ));
        assert!(!check());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn fallback_check_finishes_while_presentation_holds_devices_behind_a_queued_agents_writer() {
        use enclos_protocol::held_task::{DecisionOwner, HoldSnapshot};
        use std::sync::{TryLockError, mpsc};
        use std::time::Duration;

        let (_dir, mut hub, store, phone, _) = fixture();
        let (pusher, jobs) = crate::bridge::push::Pusher::queued();
        Arc::get_mut(&mut hub).unwrap().push = Some((pusher, "synthetic-host".into()));
        hub.devices.lock().unwrap().clear();
        store.set_quiet_decisions(&phone.id, true).unwrap();
        store.set_push_token(&phone.id, "synthetic-token").unwrap();
        let (mut plugin, replies) = fake_plugin(
            &hub,
            vec![Capability::HeldTasks, Capability::HeldTaskDecisions],
        );
        let mut held = task("current");
        held.decision_owner = Some(DecisionOwner::Person);
        say(
            &mut plugin,
            "snapshot",
            FromPlugin::HeldTaskSnapshot(HoldSnapshot {
                revision: 1,
                observed_at: now(),
                truncated: false,
                tasks: vec![held],
            }),
        );
        assert!(matches!(
            plugin_frame(&replies).body,
            FromBridge::Ack { .. }
        ));
        let check = jobs.try_recv().unwrap().decision_is_current.unwrap();
        assert!(check());

        // Another person's connection leaves the alert current; the
        // person's own connection suppresses it.
        let (guest, _guest_frames) = channel();
        hub.devices
            .lock()
            .unwrap()
            .insert("guest-device".into(), (GUEST.into(), guest.into(), 1));
        assert!(check());
        let (own, _own_frames) = channel();
        hub.devices
            .lock()
            .unwrap()
            .insert(phone.id.clone(), (OWNER.into(), own.into(), 1));
        assert!(!check());
        hub.devices.lock().unwrap().remove(&phone.id);
        assert!(check());

        // Every wait below is bounded. Should the test thread panic, its
        // senders drop and each paused party resumes at once. A real
        // deadlock cannot be unwound: its threads are left parked and the
        // test fails at the timeout instead of hanging the suite.
        let bound = Duration::from_secs(5);
        let (paused, at_checkpoint) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let released = std::sync::Mutex::new(released);
        hub.held_tasks.lock().unwrap().holding_fallback_sources = Some(Box::new(move || {
            let _ = paused.send(());
            let _ = released.lock().unwrap().recv_timeout(bound);
        }));

        // 1. The push worker's final check, paused holding the held-task,
        //    plugin and agents guards.
        let (checked, callback) = mpsc::channel();
        std::thread::spawn(move || {
            let current = check();
            let _ = checked.send(current);
        });
        at_checkpoint
            .recv_timeout(bound)
            .expect("the check reaches its source guards");

        // 2. Presentation: holds the real device guard, then asks whether
        //    each connected person sees the agent, as the name and photo
        //    broadcasts do.
        let (holding, presenter_holds) = mpsc::channel();
        let (go, present) = mpsc::channel::<()>();
        let (shown, presenter) = mpsc::channel();
        let presenting = Arc::clone(&hub);
        std::thread::spawn(move || {
            let devices = presenting.devices.lock().unwrap();
            let _ = holding.send(());
            let _ = present.recv_timeout(bound);
            let sees: Vec<bool> = devices
                .values()
                .map(|(person, _, _)| presenting.sees_agent(person, AGENT).unwrap())
                .collect();
            drop(devices);
            let _ = shown.send(sees);
        });
        presenter_holds
            .recv_timeout(bound)
            .expect("presentation holds devices");

        // 3. A change of the served agents, queued behind the check's read.
        let (wrote, writer) = mpsc::channel();
        let writing = Arc::clone(&hub);
        std::thread::spawn(move || {
            drop(writing.agents.write().unwrap());
            let _ = wrote.send(());
        });
        let deadline = std::time::Instant::now() + bound;
        // The paused check holds a read guard, so WouldBlock proves the
        // writer is queued and keeps new readers out.
        while !matches!(hub.agents.try_read(), Err(TryLockError::WouldBlock)) {
            assert!(std::time::Instant::now() < deadline, "writer never queued");
            std::thread::yield_now();
        }

        // Presentation now waits for agents behind the writer, still
        // holding devices; then the check resumes.
        go.send(()).unwrap();
        release.send(()).unwrap();
        let current = callback
            .recv_timeout(bound)
            .expect("the check finishes while presentation holds devices");
        writer
            .recv_timeout(bound)
            .expect("the agents writer finishes");
        let sees = presenter
            .recv_timeout(bound)
            .expect("presentation finishes");
        hub.held_tasks.lock().unwrap().holding_fallback_sources = None;
        assert!(
            current,
            "the person is not connected and the hold is current"
        );
        // The one connected device is another person's, who is shown no
        // agent; the question still took the agents and devices guards.
        assert_eq!(sees, vec![false]);
    }

    #[test]
    fn fallback_check_sees_a_person_who_connected_after_the_early_presence_check() {
        use enclos_protocol::held_task::{DecisionOwner, HoldSnapshot};

        let (_dir, mut hub, store, phone, _) = fixture();
        let (pusher, jobs) = crate::bridge::push::Pusher::queued();
        Arc::get_mut(&mut hub).unwrap().push = Some((pusher, "synthetic-host".into()));
        hub.devices.lock().unwrap().clear();
        store.set_quiet_decisions(&phone.id, true).unwrap();
        store.set_push_token(&phone.id, "synthetic-token").unwrap();
        let (mut plugin, replies) = fake_plugin(
            &hub,
            vec![Capability::HeldTasks, Capability::HeldTaskDecisions],
        );
        let mut held = task("current");
        held.decision_owner = Some(DecisionOwner::Person);
        say(
            &mut plugin,
            "snapshot",
            FromPlugin::HeldTaskSnapshot(HoldSnapshot {
                revision: 1,
                observed_at: now(),
                truncated: false,
                tasks: vec![held],
            }),
        );
        assert!(matches!(
            plugin_frame(&replies).body,
            FromBridge::Ack { .. }
        ));
        let check = jobs.try_recv().unwrap().decision_is_current.unwrap();
        assert!(check());

        // The phone connects once the early presence check has passed,
        // while the check holds its source guards.
        let connecting = Arc::downgrade(&hub);
        let id = phone.id.clone();
        let (own, _own_frames) = channel();
        hub.held_tasks.lock().unwrap().holding_fallback_sources = Some(Box::new(move || {
            if let Some(hub) = connecting.upgrade() {
                hub.devices
                    .lock()
                    .unwrap()
                    .insert(id.clone(), (OWNER.into(), own.clone().into(), 1));
            }
        }));
        assert!(!check(), "the person connected before the check finished");
        hub.held_tasks.lock().unwrap().holding_fallback_sources = None;
        assert!(!check());
        hub.devices.lock().unwrap().remove(&phone.id);
        assert!(check());
    }

    #[test]
    fn a_malformed_episode_on_the_wire_suppresses_only_its_cards_fallback() {
        for optional in [
            Capability::HoldEpisodes,
            Capability::HoldReminders,
            Capability::Unknown,
        ] {
            let (_dir, mut hub, store, phone, _) = fixture();
            let (pusher, jobs) = crate::bridge::push::Pusher::queued();
            Arc::get_mut(&mut hub).unwrap().push = Some((pusher, "synthetic-host".into()));
            hub.devices.lock().unwrap().clear();
            store.set_quiet_decisions(&phone.id, true).unwrap();
            store.set_push_token(&phone.id, "token").unwrap();
            let (mut plugin, replies) = fake_plugin(
                &hub,
                vec![
                    Capability::HeldTasks,
                    Capability::HeldTaskDecisions,
                    optional,
                ],
            );
            let hold = |id: &str| {
                serde_json::json!({"task":id,"title":format!("Task {id}"),"reason":"Waiting",
                    "since":1_763_000_000,"revision":"e:7","resume":"","decision_owner":"person"})
            };
            let mut malformed = hold("malformed");
            malformed["episode"] = serde_json::json!({"id":"episode","started_at":"yesterday","reminder_eligible":true});
            let mut send = |revision: u64, tasks: Vec<serde_json::Value>| {
                let frame = serde_json::json!({"v":1,"id":"snapshot","type":"held_tasks.snapshot",
                    "revision":revision,"observed_at":now(),"tasks":tasks});
                plugin.write_all(format!("{frame}\n").as_bytes()).unwrap();
                assert!(
                    matches!(plugin_frame(&replies).body, FromBridge::Ack { .. }),
                    "{optional:?}"
                );
            };
            send(1, vec![malformed.clone(), hold("current")]);

            // The snapshot is kept, the malformed episode with no episode.
            let card = store.held_task(AGENT, "malformed").unwrap().unwrap();
            assert_eq!(card.info.state, HeldTaskState::Held);
            assert_eq!(card.episode, None);
            let fallback = jobs.try_recv().expect("the well-formed hold's fallback");
            assert_eq!(fallback.device, phone.id);
            assert!(jobs.try_recv().is_err(), "{optional:?}: one fallback");
            let check = fallback.decision_is_current.unwrap();
            assert!(check());

            // The one job is the well-formed hold's: releasing it ends it.
            send(2, vec![malformed]);
            assert!(!check(), "{optional:?}");
            assert!(jobs.try_recv().is_err());
        }
    }

    #[test]
    fn fallback_requires_valid_explicit_person_and_current_authenticated_generation() {
        use enclos_protocol::held_task::{DecisionOwner, HoldEpisode, HoldSnapshot};
        for optional in [
            Capability::HoldEpisodes,
            Capability::HoldReminders,
            Capability::Unknown,
        ] {
            let (_dir, mut hub, store, phone, _) = fixture();
            let (pusher, jobs) = crate::bridge::push::Pusher::queued();
            Arc::get_mut(&mut hub).unwrap().push = Some((pusher, "synthetic-host".into()));
            hub.devices.lock().unwrap().clear();
            store.set_quiet_decisions(&phone.id, true).unwrap();
            store.set_push_token(&phone.id, "token").unwrap();
            let (_plugin, _replies) = fake_plugin(
                &hub,
                vec![
                    Capability::HeldTasks,
                    Capability::HeldTaskDecisions,
                    optional,
                ],
            );
            let generation = hub.plugins.lock().unwrap()[AGENT].generation;
            let connection = hub.held_tasks.lock().unwrap().connections[AGENT].clone();
            let report = |revision, tasks| HoldSnapshot {
                revision,
                observed_at: now(),
                truncated: false,
                tasks,
            };
            let mut person = task("current");
            person.decision_owner = Some(DecisionOwner::Person);
            let mut team = task("team");
            team.decision_owner = Some(DecisionOwner::Team);
            let mut invalid = task("invalid");
            invalid.decision_owner = Some(DecisionOwner::Person);
            invalid.episode = Some(Ok(HoldEpisode {
                id: HeldTaskRevision::new("invalid-episode").unwrap(),
                started_at: 0,
                reminder_eligible: true,
            }));
            assert!(
                hub.held_task_snapshot(
                    &store,
                    AGENT,
                    &connection,
                    generation + 1,
                    report(1, vec![person.clone()])
                )
                .is_err()
            );
            assert!(
                hub.held_task_snapshot(
                    &store,
                    AGENT,
                    &connection,
                    generation,
                    report(1, vec![person.clone(), person.clone()])
                )
                .is_err()
            );
            assert!(jobs.try_recv().is_err());
            assert!(store.held_task(AGENT, "current").unwrap().is_none());

            hub.held_task_snapshot(
                &store,
                AGENT,
                &connection,
                generation,
                report(2, vec![person.clone(), invalid, team]),
            )
            .unwrap();
            let fallback = jobs.try_recv().unwrap();
            assert_eq!(fallback.device, phone.id);
            assert!(jobs.try_recv().is_err());
            let check = fallback.decision_is_current.unwrap();
            assert!(check());
            assert!(
                hub.held_task_snapshot(&store, AGENT, &connection, generation, report(1, vec![]))
                    .is_err()
            );

            // Exercise the window after the endpoint list has been replaced
            // and before the old reader has processed its shutdown.
            let mut replaced = hub.agents().as_ref().clone();
            replaced[0].socket.set_extension("replacement");
            *hub.agents.write().unwrap() = Arc::new(replaced);
            assert!(!check());
            assert!(
                hub.held_task_snapshot(
                    &store,
                    AGENT,
                    &connection,
                    generation,
                    report(3, vec![person])
                )
                .is_err()
            );
            assert!(jobs.try_recv().is_err());
        }
    }

    #[test]
    fn quiet_decisions_project_person_and_unknown_and_reconcile_in_place() {
        use enclos_protocol::held_task::{DecisionOwner, HoldSnapshot, WaitsOn};
        let (_dir, hub, store, phone, _) = fixture();
        let (mut plugin, replies) = fake_plugin(
            &hub,
            vec![
                Capability::HeldTasks,
                Capability::HeldTaskDecisions,
                Capability::HoldSnapshotLimits,
            ],
        );
        let mut person = task("person");
        person.decision_owner = Some(DecisionOwner::Person);
        let mut team = task("team");
        team.decision_owner = Some(DecisionOwner::Team);
        let unknown = task("unknown");
        let observed_at = now();
        let send = |plugin: &mut UnixStream, revision, truncated, tasks| {
            say(
                plugin,
                "decision-snapshot",
                FromPlugin::HeldTaskSnapshot(HoldSnapshot {
                    revision,
                    observed_at,
                    truncated,
                    tasks,
                }),
            );
            plugin_frame(&replies).body
        };
        assert!(matches!(
            send(
                &mut plugin,
                2,
                false,
                vec![person.clone(), team, unknown.clone()]
            ),
            FromBridge::Ack { .. }
        ));
        let items = || {
            hub.open_item_frames(&store, OWNER)
                .unwrap()
                .into_iter()
                .flat_map(|frame| match frame {
                    ToDevice::OpenItems { items, .. } => items,
                    _ => vec![],
                })
                .map(|item| (item.id, item.waits_on))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            items(),
            [
                ("person".into(), Some(WaitsOn::Person)),
                ("unknown".into(), Some(WaitsOn::Unknown))
            ]
        );
        store.set_quiet_decisions(&phone.id, true).unwrap();
        assert!(matches!(
            send(&mut plugin, 1, false, vec![]),
            FromBridge::Error(ErrorBody {
                code: ErrorCode::Conflict,
                ..
            })
        ));
        assert_eq!(items().len(), 2);
        {
            let _admission = hub.held_tasks.lock().unwrap();
            assert_eq!(
                hub.hold_snapshot_status(AGENT, OWNER),
                (
                    enclos_protocol::feature_progress::Availability::Current,
                    Some(observed_at),
                    false,
                )
            );
        }
        let messages = store.since(OWNER, 0).unwrap().len();
        assert!(matches!(
            send(&mut plugin, 3, true, vec![unknown]),
            FromBridge::Ack { .. }
        ));
        assert_eq!(items(), [("unknown".into(), Some(WaitsOn::Unknown))]);
        assert_eq!(store.since(OWNER, 0).unwrap().len(), messages);
        assert!(matches!(
            hub.held_task_status(
                &store,
                &phone,
                OWNER,
                MessageId::new("limited").unwrap(),
                AGENT.into()
            ),
            ToDevice::HeldTaskStatus {
                truncated: true,
                ..
            }
        ));
        let connection = hub.held_tasks.lock().unwrap().connections[AGENT].clone();
        hub.held_task_disconnected(&store, AGENT, &connection);
        assert!(matches!(
            hub.held_task_status(&store, &phone, OWNER, MessageId::new("offline").unwrap(), AGENT.into()),
            ToDevice::HeldTaskStatus { availability: enclos_protocol::feature_progress::Availability::Stale,
                observed_at: Some(time), .. } if time == observed_at
        ));
        assert!(
            !hub.held_tasks
                .lock()
                .unwrap()
                .reminder_candidates
                .contains_key(AGENT)
        );
        assert_eq!(items(), [("unknown".into(), Some(WaitsOn::Unknown))]);
        let capabilities = [Capability::HeldTasks, Capability::HeldTaskDecisions];
        let generation = hub.plugins.lock().unwrap()[AGENT].generation;
        hub.held_task_connected(Some(&store), AGENT, "reconnected", &capabilities);
        let fresh = |revision, tasks| HoldSnapshot {
            revision,
            observed_at: now(),
            truncated: false,
            tasks,
        };
        hub.held_task_snapshot(
            &store,
            AGENT,
            "reconnected",
            generation,
            fresh(1, vec![task("unknown")]),
        )
        .unwrap();
        assert_eq!(items(), [("unknown".into(), Some(WaitsOn::Unknown))]);
        assert!(matches!(
            hub.hold_snapshot_status(AGENT, OWNER),
            (
                enclos_protocol::feature_progress::Availability::Current,
                Some(_),
                false
            )
        ));
        hub.held_task_snapshot(&store, AGENT, "reconnected", generation, fresh(2, vec![]))
            .unwrap();
        assert!(items().is_empty());
        store.set_host(GUEST).unwrap();
        assert!(store.held_tasks_for(GUEST).unwrap().is_empty());
        assert!(store.held_task(AGENT, "unknown").unwrap().is_none());
        assert_eq!(
            hub.hold_snapshot_status(AGENT, GUEST),
            (
                enclos_protocol::feature_progress::Availability::Unknown,
                None,
                false
            )
        );
    }

    #[test]
    fn quiet_decision_grace_uses_continuous_monotonic_and_source_time() {
        use enclos_protocol::held_task::HoldEpisode;
        let start = Instant::now();
        let observation = |elapsed, reported: i64| HoldObservation {
            revision: elapsed + 1,
            observed_at: 1000 + reported,
            received_at: start + Duration::from_secs(elapsed),
            invalidated: false,
            truncated: false,
        };
        assert!(observation(0, 0).current_at(1_000));
        assert!(!observation(0, 0).current_at(999));
        assert!(!observation(0, 0).current_at(1_045));
        let candidate = ReminderCandidate {
            episode: HoldEpisode {
                id: HeldTaskRevision::new("source-episode-1").unwrap(),
                started_at: 1000,
                reminder_eligible: true,
            },
            first_seen: start,
            recipient: OWNER.into(),
        };
        assert!(!reminder_due(&candidate, observation(899, 900)));
        assert!(!reminder_due(&candidate, observation(900, 899)));
        assert!(reminder_due(&candidate, observation(900, 900)));
        assert!(continuous(observation(870, 870), observation(900, 900)));
        assert!(!continuous(observation(870, 870), observation(900, 869)));
        assert!(!continuous(observation(870, 870), observation(900, 910)));
        assert!(!continuous(observation(800, 800), observation(900, 900)));
    }

    #[test]
    fn feature_progress_preserves_reported_parallel_stages_and_rejects_replay() {
        use enclos_protocol::feature_progress::{Availability, Feature, Snapshot, Stage, Wait};
        let (_dir, hub, store, phone, _) = fixture();
        let (mut plugin, replies) = fake_plugin(&hub, vec![Capability::FeatureProgress]);
        let observed_at = now();
        let snapshot = Snapshot {
            revision: 2,
            observed_at,
            features: vec![Feature {
                id: HeldTaskId::new("feature-1").unwrap(),
                label: "Synthetic feature".into(),
                stages: vec![
                    Stage {
                        label: "Trial\u{202e}".into(),
                        owner: Some("worker".into()),
                        status: Some("active".into()),
                        wait: None,
                        reason: None,
                    },
                    Stage {
                        label: "Evaluation".into(),
                        owner: None,
                        status: None,
                        wait: Some(Wait::Unknown),
                        reason: None,
                    },
                ],
            }],
        };
        say(
            &mut plugin,
            "feature-report",
            FromPlugin::FeatureProgress(snapshot.clone()),
        );
        assert!(matches!(
            plugin_frame(&replies).body,
            FromBridge::Ack { .. }
        ));
        say(
            &mut plugin,
            "old-feature-report",
            FromPlugin::FeatureProgress(Snapshot {
                revision: 1,
                observed_at,
                features: vec![],
            }),
        );
        assert!(matches!(
            plugin_frame(&replies).body,
            FromBridge::Error(ErrorBody {
                code: ErrorCode::Conflict,
                ..
            })
        ));
        let request = MessageId::new("feature-get").unwrap();
        let view = hub.feature_progress(&store, &phone, OWNER, request.clone(), AGENT.into());
        assert!(
            matches!(view, ToDevice::FeatureProgress { availability: Availability::Current, snapshot: Some(current), .. }
            if Some(&current) == snapshot.normalized().as_ref())
        );
        assert!(matches!(
            hub.feature_progress(&store, &phone, GUEST, request.clone(), AGENT.into()),
            ToDevice::Error(ErrorBody {
                code: ErrorCode::NotFound,
                ..
            })
        ));
        hub.plugins.lock().unwrap().remove(AGENT);
        assert!(matches!(
            hub.feature_progress(&store, &phone, OWNER, request, AGENT.into()),
            ToDevice::FeatureProgress {
                availability: Availability::Stale,
                snapshot: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn feature_progress_and_decisions_distinguish_unknown_from_unsupported() {
        use enclos_protocol::feature_progress::Availability;
        let (_dir, hub, store, phone, _) = fixture();
        let request = MessageId::new("projection-status").unwrap();
        let progress =
            || hub.feature_progress(&store, &phone, OWNER, request.clone(), AGENT.into());
        assert!(matches!(
            progress(),
            ToDevice::FeatureProgress {
                availability: Availability::Unknown,
                snapshot: None,
                ..
            }
        ));
        let (_legacy, _replies) = fake_plugin(&hub, vec![Capability::HeldTasks]);
        assert!(matches!(
            progress(),
            ToDevice::FeatureProgress {
                availability: Availability::Unsupported,
                snapshot: None,
                ..
            }
        ));
        assert!(matches!(
            hub.held_task_status(&store, &phone, OWNER, request, AGENT.into()),
            ToDevice::HeldTaskStatus {
                availability: Availability::Unsupported,
                episodes: false,
                reminders: false,
                ..
            }
        ));
    }

    #[test]
    fn quiet_fallback_tracks_question_changes_and_rearms_after_continuous_release() {
        use enclos_protocol::held_task::{DecisionOwner, HeldTaskAsk, HoldSnapshot};
        let (_dir, mut hub, store, phone, _) = fixture();
        let (pusher, jobs) = crate::bridge::push::Pusher::queued();
        Arc::get_mut(&mut hub).unwrap().push = Some((pusher, "synthetic-host".into()));
        hub.devices.lock().unwrap().clear();
        store.set_quiet_decisions(&phone.id, true).unwrap();
        store.set_push_token(&phone.id, "synthetic-token").unwrap();
        let capabilities = vec![Capability::HeldTasks, Capability::HeldTaskDecisions];
        let (mut plugin, replies) = fake_plugin(&hub, capabilities.clone());
        let report = |plugin: &mut UnixStream, replies: &_, revision, task: Option<HeldTask>| {
            say(
                plugin,
                "fallback",
                FromPlugin::HeldTaskSnapshot(HoldSnapshot {
                    revision,
                    observed_at: now(),
                    truncated: false,
                    tasks: task.into_iter().collect(),
                }),
            );
            assert!(matches!(plugin_frame(replies).body, FromBridge::Ack { .. }));
        };
        let mut held = task("fallback");
        held.decision_owner = Some(DecisionOwner::Person);
        held.ask = Some(HeldTaskAsk {
            decision: "Approve the draft?".into(),
            blocked: String::new(),
            choices: vec![],
            recommended: None,
            settled: false,
            asked: Some(1),
            attachments: vec![],
        });
        report(&mut plugin, &replies, 1, Some(held.clone()));
        let initial = jobs.try_recv().expect("initial quiet-phone alert");
        assert_eq!(initial.device, phone.id);
        let initial = initial.decision_is_current.unwrap();
        assert!(initial());
        let first = hub.held_tasks.lock().unwrap().alert_observations[AGENT].clone();
        held.ask.as_mut().unwrap().settled = true;
        report(&mut plugin, &replies, 2, Some(held.clone()));
        assert!(!initial());
        assert_eq!(
            store
                .held_task(AGENT, "fallback")
                .unwrap()
                .unwrap()
                .info
                .state,
            HeldTaskState::Answered
        );
        assert!(matches!(
            jobs.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
        held.ask.as_mut().unwrap().settled = false;
        held.ask.as_mut().unwrap().asked = Some(2);
        report(&mut plugin, &replies, 3, Some(held.clone()));
        assert_eq!(
            store
                .held_task(AGENT, "fallback")
                .unwrap()
                .unwrap()
                .info
                .state,
            HeldTaskState::Held
        );
        assert!(matches!(
            jobs.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
        assert!(
            !initial(),
            "the same-words re-ask must not revive the initial job"
        );

        held.ask.as_mut().unwrap().settled = true;
        report(&mut plugin, &replies, 4, Some(held.clone()));
        assert!(matches!(
            jobs.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
        let ask = held.ask.as_mut().unwrap();
        ask.settled = false;
        ask.asked = Some(3);
        ask.decision = "Approve the revised draft?".into();
        report(&mut plugin, &replies, 5, Some(held.clone()));
        let changed = jobs.try_recv().expect("materially changed question alert");
        assert_eq!(changed.device, phone.id);
        assert_eq!(changed.preview.as_slice(), DECISION_PREVIEW);
        assert!(matches!(
            jobs.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
        let changed = changed.decision_is_current.unwrap();
        assert!(changed());
        report(&mut plugin, &replies, 6, None);
        assert!(!changed());
        report(&mut plugin, &replies, 7, Some(held.clone()));
        assert_eq!(
            hub.held_tasks.lock().unwrap().alert_observations[AGENT],
            first
        );
        let rearmed = jobs.try_recv().unwrap().decision_is_current.unwrap();
        assert!(rearmed());

        plugin.shutdown(std::net::Shutdown::Both).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while hub.plugins.lock().unwrap().contains_key(AGENT) {
            assert!(
                std::time::Instant::now() < deadline,
                "plugin did not disconnect"
            );
            std::thread::yield_now();
        }
        assert!(!rearmed());
        assert!(
            !hub.held_tasks
                .lock()
                .unwrap()
                .alert_observations
                .contains_key(AGENT)
        );
        std::fs::remove_file(&hub.agents()[0].socket).unwrap();
        let (mut plugin, replies) = fake_plugin(&hub, capabilities);
        report(&mut plugin, &replies, 1, None);
        report(&mut plugin, &replies, 2, Some(held.clone()));
        assert_ne!(
            hub.held_tasks.lock().unwrap().alert_observations[AGENT],
            first
        );
        assert!(!rearmed());
        assert!(jobs.try_recv().is_err());

        report(&mut plugin, &replies, 3, None);
        report(&mut plugin, &replies, 4, Some(held));
        let current = jobs.try_recv().unwrap().decision_is_current.unwrap();
        assert!(current());
        let (connected, _messages) = channel();
        hub.devices
            .lock()
            .unwrap()
            .insert(phone.id.clone(), (OWNER.into(), connected.into(), 1));
        assert!(!current());
        let mut another = task("present");
        another.decision_owner = Some(DecisionOwner::Person);
        report(&mut plugin, &replies, 5, Some(another));
        assert!(jobs.try_recv().is_err());
        hub.devices.lock().unwrap().clear();
        let mut another = task("revoked");
        another.decision_owner = Some(DecisionOwner::Person);
        report(&mut plugin, &replies, 6, Some(another));
        let current = jobs.try_recv().unwrap().decision_is_current.unwrap();
        assert!(current());
        store.remove_device(&phone.id).unwrap();
        assert!(!current());
        assert!(jobs.try_recv().is_err());
    }

    #[test]
    fn quiet_fallback_does_not_repeat_across_reminder_capability_round_trip() {
        use crate::bridge::push::{Job, Outcome, Payload, PushService, Pusher, test_push_key};
        use enclos_protocol::held_task::{DecisionOwner, HeldTaskAsk, HoldEpisode, HoldSnapshot};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingProvider(Arc<AtomicUsize>);

        impl PushService for CountingProvider {
            fn send(&mut self, _token: &str, _payload: &Payload) -> Option<Outcome> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Some(Outcome::Sent)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut hub = test_hub(dir.path());
        let store = hub.store().unwrap();
        store.ensure_home(AGENT, OWNER, true).unwrap();
        let token = "synthetic-token";
        let phone = Device {
            push_key: test_push_key(),
            push_token: Some(token.into()),
            ..device("phone", OWNER)
        };
        store.add_device(&phone).unwrap();
        store.set_quiet_decisions(&phone.id, true).unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let host = "synthetic-host";
        let pusher = Pusher::start(
            Box::new(CountingProvider(Arc::clone(&attempts))),
            host.into(),
            hub.store_path.clone(),
        );
        Arc::get_mut(&mut hub).unwrap().push = Some((pusher.clone(), host.into()));

        let assert_attempts = |expected, phase| {
            // A marker reaches the currentness check and cancels before send.
            // A second marker also waits for chat jobs sorted after the first
            // marker in its batch.
            for _ in 0..2 {
                let (done, reached) = channel();
                pusher.push(Job {
                    device: phone.id.clone(),
                    person: phone.person.clone(),
                    token: token.into(),
                    push_key: phone.push_key.clone(),
                    seq: 0,
                    preview: DECISION_PREVIEW.to_vec(),
                    decision_is_current: Some(Box::new(move || {
                        done.send(()).unwrap();
                        false
                    })),
                });
                reached.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            assert_eq!(attempts.load(Ordering::Relaxed), expected, "{phase}");
        };
        let listener = UnixListener::bind(&hub.agents()[0].socket).unwrap();
        let unsupported = vec![Capability::HeldTasks, Capability::HeldTaskDecisions];
        let mut supported = unsupported.clone();
        supported.extend([Capability::HoldEpisodes, Capability::HoldReminders]);
        let connect = |capabilities| connect_fake_plugin(&hub, AGENT, &listener, capabilities);
        let disconnect = |plugin: UnixStream| {
            plugin.shutdown(std::net::Shutdown::Both).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while hub.plugins.lock().unwrap().contains_key(AGENT) {
                assert!(Instant::now() < deadline, "plugin did not disconnect");
                std::thread::yield_now();
            }
        };
        let report = |plugin: &mut UnixStream, replies: &_, revision, task: Option<HeldTask>| {
            say(
                plugin,
                "fallback-round-trip",
                FromPlugin::HeldTaskSnapshot(HoldSnapshot {
                    revision,
                    observed_at: now(),
                    truncated: false,
                    tasks: task.into_iter().collect(),
                }),
            );
            assert!(matches!(plugin_frame(replies).body, FromBridge::Ack { .. }));
        };
        let mut held = task("fallback");
        held.decision_owner = Some(DecisionOwner::Person);
        held.ask = Some(HeldTaskAsk {
            decision: "Approve the draft?".into(),
            blocked: String::new(),
            choices: vec![],
            recommended: None,
            settled: false,
            asked: Some(1),
            attachments: vec![],
        });

        let (mut plugin, replies) = connect(unsupported.clone());
        report(&mut plugin, &replies, 1, Some(held.clone()));
        assert_attempts(1, "initial fallback");
        disconnect(plugin);

        let (mut plugin, replies) = connect(supported);
        let mut with_episode = held.clone();
        with_episode.episode = Some(Ok(HoldEpisode {
            id: HeldTaskRevision::new("source-episode-1").unwrap(),
            started_at: now() - REMINDER_GRACE.as_secs() as i64,
            reminder_eligible: true,
        }));
        report(&mut plugin, &replies, 1, Some(with_episode.clone()));
        assert_attempts(1, "switch to reminder support");
        {
            let mut requests = hub.held_tasks.lock().unwrap();
            let observation = requests.observations[AGENT];
            let candidate = requests
                .reminder_candidates
                .get_mut(AGENT)
                .unwrap()
                .get_mut("fallback")
                .unwrap();
            candidate.first_seen = observation.received_at - REMINDER_GRACE;
            assert!(reminder_due(candidate, observation));
        }
        report(&mut plugin, &replies, 2, Some(with_episode));
        assert_attempts(1, "supported reminder after grace");
        disconnect(plugin);

        let (mut plugin, replies) = connect(unsupported);
        report(&mut plugin, &replies, 1, Some(held.clone()));
        assert_attempts(1, "switch back to fallback");
        let observation = hub.held_tasks.lock().unwrap().alert_observations[AGENT].clone();
        report(&mut plugin, &replies, 2, None);
        assert_eq!(
            hub.held_tasks.lock().unwrap().alert_observations[AGENT],
            observation
        );
        assert_attempts(1, "continuous authoritative release");
        report(&mut plugin, &replies, 3, Some(held));
        assert_eq!(
            hub.held_tasks.lock().unwrap().alert_observations[AGENT],
            observation
        );
        assert_attempts(2, "rehold after release");
    }

    #[test]
    fn supported_episode_changes_require_continuous_known_history() {
        use enclos_protocol::held_task::{DecisionOwner, HoldEpisode, HoldSnapshot};
        for scenario in [
            "continuous",
            "gap",
            "reconnect",
            "truncated",
            "no episode",
            "changed start",
        ] {
            let (_dir, mut hub, store, phone, _) = fixture();
            let (pusher, jobs) = crate::bridge::push::Pusher::queued();
            Arc::get_mut(&mut hub).unwrap().push = Some((pusher, "synthetic-host".into()));
            hub.devices.lock().unwrap().clear();
            store.set_quiet_decisions(&phone.id, true).unwrap();
            store.set_push_token(&phone.id, "synthetic-token").unwrap();
            let capabilities = vec![
                Capability::HeldTasks,
                Capability::HeldTaskDecisions,
                Capability::HoldEpisodes,
                Capability::HoldReminders,
                Capability::HoldSnapshotLimits,
            ];
            let (mut plugin, mut replies) = fake_plugin(&hub, capabilities.clone());
            let observed_at = now();
            let report =
                |plugin: &mut UnixStream, replies: &_, revision, truncated, task: HeldTask| {
                    say(
                        plugin,
                        "supported",
                        FromPlugin::HeldTaskSnapshot(HoldSnapshot {
                            revision,
                            observed_at,
                            truncated,
                            tasks: vec![task],
                        }),
                    );
                    assert!(matches!(plugin_frame(replies).body, FromBridge::Ack { .. }));
                };
            let mut held = task("remind");
            held.decision_owner = Some(DecisionOwner::Person);
            let mut episode = HoldEpisode {
                id: HeldTaskRevision::new("source-episode-1").unwrap(),
                started_at: observed_at - 910,
                reminder_eligible: true,
            };
            held.episode = (scenario != "no episode").then(|| Ok(episode.clone()));
            report(
                &mut plugin,
                &replies,
                1,
                scenario == "truncated",
                held.clone(),
            );
            let first_token = hub.held_tasks.lock().unwrap().alert_observations[AGENT].clone();
            let establish_grace = || {
                let mut requests = hub.held_tasks.lock().unwrap();
                let received_at = requests.observations[AGENT].received_at;
                requests
                    .reminder_candidates
                    .get_mut(AGENT)
                    .unwrap()
                    .get_mut("remind")
                    .unwrap()
                    .first_seen = received_at - REMINDER_GRACE;
            };
            let first_job = (scenario == "continuous").then(|| {
                establish_grace();
                hub.remind_held(&store, AGENT).unwrap();
                let check = jobs.try_recv().unwrap().decision_is_current.unwrap();
                assert!(check());
                check
            });
            if scenario == "gap" {
                hub.held_tasks
                    .lock()
                    .unwrap()
                    .observations
                    .get_mut(AGENT)
                    .unwrap()
                    .received_at -= REMINDER_GRACE;
            }
            let next_revision = if scenario == "reconnect" {
                plugin.shutdown(std::net::Shutdown::Both).unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while hub.plugins.lock().unwrap().contains_key(AGENT) {
                    assert!(Instant::now() < deadline, "plugin did not disconnect");
                    std::thread::yield_now();
                }
                std::fs::remove_file(&hub.agents()[0].socket).unwrap();
                (plugin, replies) = fake_plugin(&hub, capabilities);
                1
            } else {
                2
            };
            if scenario != "changed start" {
                episode.id = HeldTaskRevision::new("source-episode-2").unwrap();
            }
            episode.started_at += 1;
            held.episode = Some(Ok(episode));
            report(&mut plugin, &replies, next_revision, false, held.clone());
            if let Some(check) = first_job {
                assert!(!check());
            }
            // A second report of E2 cannot turn a rejected transition into a match.
            report(&mut plugin, &replies, next_revision + 1, false, held);
            assert!(jobs.try_recv().is_err());
            hub.remind_held(&store, AGENT).unwrap();
            assert!(jobs.try_recv().is_err(), "{scenario}");
            assert_eq!(
                hub.held_tasks.lock().unwrap().alert_observations[AGENT] == first_token,
                !matches!(scenario, "gap" | "reconnect" | "truncated"),
                "{scenario}"
            );
            establish_grace();
            hub.remind_held(&store, AGENT).unwrap();
            if scenario == "continuous" {
                let job = jobs.try_recv().expect("new source episode reminder");
                assert_eq!(job.device, phone.id);
                assert!((job.decision_is_current.unwrap())());
            }
            assert!(jobs.try_recv().is_err(), "{scenario}");
            let claims: i64 = rusqlite::Connection::open(&hub.store_path)
                .unwrap()
                .query_row("SELECT COUNT(*) FROM hold_reminder_claims", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(
                claims,
                if scenario == "continuous" { 2 } else { 0 },
                "{scenario}"
            );
        }
    }

    #[test]
    fn quiet_decision_claim_survives_restart_and_final_check_cancels_revoked_push() {
        use enclos_protocol::held_task::{DecisionOwner, HoldEpisode, HoldSnapshot};
        let (dir, mut hub, store, phone, _) = fixture();
        let (pusher, jobs) = crate::bridge::push::Pusher::queued();
        Arc::get_mut(&mut hub).unwrap().push = Some((pusher, "synthetic-host".into()));
        hub.devices.lock().unwrap().clear();
        store.set_quiet_decisions(&phone.id, true).unwrap();
        store.set_push_token(&phone.id, "synthetic-token").unwrap();
        let episode = HoldEpisode {
            id: HeldTaskRevision::new("source-episode-1").unwrap(),
            started_at: now() - 901,
            reminder_eligible: true,
        };
        let mut held = task("remind");
        held.decision_owner = Some(DecisionOwner::Person);
        held.episode = Some(Ok(episode.clone()));
        let home = store.home_of(AGENT).unwrap().unwrap();
        let report = |hub: &Arc<Hub>| {
            let (mut plugin, replies) = fake_plugin(
                hub,
                vec![
                    Capability::HeldTasks,
                    Capability::HeldTaskDecisions,
                    Capability::HoldEpisodes,
                    Capability::HoldReminders,
                ],
            );
            say(
                &mut plugin,
                "supported",
                FromPlugin::HeldTaskSnapshot(HoldSnapshot {
                    revision: 1,
                    observed_at: now(),
                    truncated: false,
                    tasks: vec![held.clone()],
                }),
            );
            assert!(matches!(
                plugin_frame(&replies).body,
                FromBridge::Ack { .. }
            ));
            plugin
        };
        let _plugin = report(&hub);
        let establish_grace = |hub: &Hub| {
            let mut requests = hub.held_tasks.lock().unwrap();
            let received_at = requests.observations[AGENT].received_at;
            requests
                .reminder_candidates
                .get_mut(AGENT)
                .unwrap()
                .get_mut("remind")
                .unwrap()
                .first_seen = received_at - REMINDER_GRACE;
        };
        establish_grace(&hub);
        hub.remind_held(&store, AGENT).unwrap();
        let job = jobs.try_recv().unwrap();
        assert_eq!(job.preview, DECISION_PREVIEW);
        let recheck = job.decision_is_current.unwrap();
        assert!(recheck());
        let mut restarted = test_hub(dir.path());
        let (pusher, after_restart) = crate::bridge::push::Pusher::queued();
        Arc::get_mut(&mut restarted).unwrap().push = Some((pusher, "synthetic-host".into()));
        let reopened = restarted.store().unwrap();
        assert!(restarted.held_tasks.lock().unwrap().observations.is_empty());
        restarted.remind_held(&reopened, AGENT).unwrap();
        assert!(after_restart.try_recv().is_err());
        // A newly established grace on the restarted hub still cannot claim
        // the same episode a second time.
        std::fs::remove_file(&restarted.agents()[0].socket).unwrap();
        let _restarted_plugin = report(&restarted);
        establish_grace(&restarted);
        restarted.remind_held(&reopened, AGENT).unwrap();
        assert!(after_restart.try_recv().is_err());
        store.set_quiet_decisions(&phone.id, false).unwrap();
        assert!(!recheck());
        store.set_quiet_decisions(&phone.id, true).unwrap();
        store
            .set_push_token(&phone.id, "new-synthetic-token")
            .unwrap();
        assert!(!recheck());
        store.set_push_token(&phone.id, "synthetic-token").unwrap();
        store.report_held_tasks(AGENT, &home, &[]).unwrap();
        assert!(!recheck());
        held.episode = Some(Ok(HoldEpisode {
            id: HeldTaskRevision::new("source-episode-2").unwrap(),
            started_at: now(),
            reminder_eligible: true,
        }));
        store.report_held_tasks(AGENT, &home, &[held]).unwrap();
        assert!(!recheck());
        hub.remind_held(&store, AGENT).unwrap();
        assert!(jobs.try_recv().is_err());
    }

    fn next(rx: &Receiver<ToDevice>) -> ToDevice {
        rx.recv_timeout(Duration::from_secs(5))
            .expect("a frame for the device")
    }

    fn card(frame: ToDevice) -> HeldTaskInfo {
        match frame {
            ToDevice::HeldTask { held_task } => held_task,
            other => panic!("a held task's card, not {other:?}"),
        }
    }

    fn plugin_frame(rx: &Receiver<Envelope<FromBridge>>) -> Envelope<FromBridge> {
        rx.recv_timeout(Duration::from_secs(5))
            .expect("a frame for the plugin")
    }

    fn resume(task: &str, revision: u64) -> ResumeRequest {
        ResumeRequest {
            agent: AGENT.into(),
            task: HeldTaskId::new(task).unwrap(),
            revision,
        }
    }

    fn resume_lines(store: &Store) -> Vec<String> {
        store
            .log_lines(100)
            .unwrap()
            .into_iter()
            .filter(|l| l.event == "held_task.resume")
            .map(|l| {
                assert_eq!(l.device.as_deref(), Some("phone"));
                assert_eq!(l.person.as_deref(), Some(OWNER));
                l.reason.unwrap()
            })
            .collect()
    }

    fn wait_for_resume_audit(store: &Store) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while resume_lines(store).is_empty() {
            assert!(Instant::now() < deadline, "Resume never reached admission");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// A plugin with the capability, which reported `t1`; the report's
    /// ack and the card's two frames already read.
    fn reported(
        hub: &Arc<Hub>,
        rx: &Receiver<ToDevice>,
    ) -> (UnixStream, Receiver<Envelope<FromBridge>>) {
        let (mut plugin, from_bridge) = fake_plugin(hub, vec![Capability::HeldTasks]);
        say(
            &mut plugin,
            "report-1",
            FromPlugin::HeldTasks {
                tasks: vec![task("t1")],
            },
        );
        plugin_frame(&from_bridge);
        next(rx);
        next(rx);
        (plugin, from_bridge)
    }

    #[test]
    fn a_resume_waiting_for_a_busy_writer_does_not_stall_the_shared_sweep() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge) = reported(&hub, &rx);
        let out = Arc::clone(&hub.plugins.lock().unwrap().get(AGENT).unwrap().out);
        let busy = out.lock().unwrap();
        let worker_hub = Arc::clone(&hub);
        let worker = std::thread::spawn(move || {
            let store = worker_hub.store().unwrap();
            worker_hub.held_task_resume(
                &store,
                &phone,
                OWNER,
                MessageId::new("busy-writer").unwrap(),
                resume("t1", 0),
            )
        });

        // The persisted audit proves the worker reached admission while we
        // still own its writer. Keep the writer busy until the sweep is tested.
        wait_for_resume_audit(&store);
        let sweep_hub = Arc::clone(&hub);
        let (swept, sweep_done) = channel();
        let sweep = std::thread::spawn(move || {
            let store = sweep_hub.store().unwrap();
            sweep_hub.expire_held_resumes(&store);
            swept.send(()).unwrap();
        });
        let result = sweep_done.recv_timeout(Duration::from_secs(2));
        drop(busy);
        worker.join().unwrap().unwrap();
        sweep.join().unwrap();
        assert!(matches!(
            plugin_frame(&from_bridge).body,
            FromBridge::HeldTaskResume { .. }
        ));
        assert_eq!(
            result,
            Ok(()),
            "the shared sweep stalled behind a busy writer"
        );
    }

    #[test]
    fn a_read_half_disconnect_waits_for_an_admitted_resume_to_dispatch() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (plugin, from_bridge) = reported(&hub, &rx);
        let out = Arc::clone(&hub.plugins.lock().unwrap().get(AGENT).unwrap().out);
        let busy = out.lock().unwrap();
        let (checkpoint, disconnected) = channel();
        hub.held_tasks.lock().unwrap().disconnect_checkpoint = Some(checkpoint);
        let worker_hub = Arc::clone(&hub);
        let (finished, dispatched) = channel();
        let worker = std::thread::spawn(move || {
            let store = worker_hub.store().unwrap();
            let result = worker_hub.held_task_resume(
                &store,
                &phone,
                OWNER,
                MessageId::new("half-close").unwrap(),
                resume("t1", 0),
            );
            let _ = finished.send(result);
        });

        wait_for_resume_audit(&store);
        // The bridge reads EOF, but the plugin can still receive the Resume.
        plugin.shutdown(std::net::Shutdown::Write).unwrap();
        let progress = disconnected.recv_timeout(Duration::from_secs(5));
        let early_answer = rx.try_recv().ok();
        drop(busy);
        dispatched
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap();
        worker.join().unwrap();
        assert!(matches!(
            plugin_frame(&from_bridge).body,
            FromBridge::HeldTaskResume { .. }
        ));
        assert_eq!(
            progress,
            Ok(DisconnectProgress::WaitingForDispatch),
            "disconnect published {early_answer:?} while the writer was held, then Resume reached the plugin"
        );
        assert_eq!(early_answer, None);
        assert!(matches!(
            next(&rx),
            ToDevice::Error(ErrorBody { of: Some(of), code: ErrorCode::Unconfirmed, .. })
                if of.as_str() == "half-close"
        ));
        assert!(hub.held_tasks.lock().unwrap().pending.is_empty());
    }

    #[test]
    fn an_admitted_resume_fences_its_report_while_another_agent_reports() {
        resume_fences_report(false);
    }

    #[test]
    fn an_admitted_resume_fences_its_snapshot_while_another_agent_reports() {
        resume_fences_report(true);
    }

    fn resume_fences_report(snapshots: bool) {
        use enclos_protocol::held_task::{DecisionOwner, HoldSnapshot};
        const OTHER: &str = "lab/other";
        let (dir, hub, store, phone, rx) = fixture();
        let report = |revision, mut task: HeldTask| {
            if snapshots {
                task.decision_owner = Some(DecisionOwner::Person);
                FromPlugin::HeldTaskSnapshot(HoldSnapshot {
                    revision,
                    observed_at: now(),
                    truncated: false,
                    tasks: vec![task],
                })
            } else {
                FromPlugin::HeldTasks { tasks: vec![task] }
            }
        };
        let (mut plugin, from_bridge) = if snapshots {
            let (mut plugin, replies) = fake_plugin(
                &hub,
                vec![Capability::HeldTasks, Capability::HeldTaskDecisions],
            );
            say(&mut plugin, "initial", report(1, task("t1")));
            assert!(matches!(
                plugin_frame(&replies).body,
                FromBridge::Ack { .. }
            ));
            (plugin, replies)
        } else {
            reported(&hub, &rx)
        };
        hub.add_served([AgentEndpoint {
            name: OTHER.into(),
            runtime: "hermes".into(),
            socket: dir.path().join("other.sock"),
            token: "test".into(),
        }]);
        store.ensure_home(OTHER, OWNER, true).unwrap();
        let (mut other, from_other) = fake_plugin_for(&hub, OTHER, vec![Capability::HeldTasks]);
        let (waiting, report_waiting) = channel();
        hub.held_tasks.lock().unwrap().report_waiting_for_admission = Some(waiting);

        let out = Arc::clone(&hub.plugins.lock().unwrap().get(AGENT).unwrap().out);
        let busy = out.lock().unwrap();
        let worker_hub = Arc::clone(&hub);
        let worker = std::thread::spawn(move || {
            let store = worker_hub.store().unwrap();
            worker_hub.held_task_resume(
                &store,
                &phone,
                OWNER,
                MessageId::new("admitted").unwrap(),
                resume("t1", 0),
            )
        });
        wait_for_resume_audit(&store);

        say(&mut plugin, "revoke", report(2, not_resumable("t1")));
        report_waiting.recv_timeout(Duration::from_secs(5)).unwrap();
        // The report observed the fence held. Admission has already written
        // its audit and installed the pending entry, but cannot write yet.
        {
            let mut requests = hub.held_tasks.lock().unwrap();
            assert_eq!(requests.pending.len(), 1);
            requests.pending.values_mut().next().unwrap().started -= TIMEOUT;
            if snapshots {
                assert_eq!(requests.observations[AGENT].revision, 1);
            }
        }
        assert_eq!(resume_lines(&store).len(), 1);
        assert!(
            store
                .held_task(AGENT, "t1")
                .unwrap()
                .unwrap()
                .info
                .resumable
        );

        say(
            &mut other,
            "other-report",
            FromPlugin::HeldTasks {
                tasks: vec![task("t2")],
            },
        );
        assert!(matches!(
            plugin_frame(&from_other).body,
            FromBridge::Ack { of } if of.as_str() == "other-report"
        ));
        assert!(store.held_task(OTHER, "t2").unwrap().is_some());

        let sweep_hub = Arc::clone(&hub);
        let (swept, sweep_done) = channel();
        let sweep = std::thread::spawn(move || {
            let store = sweep_hub.store().unwrap();
            sweep_hub.expire_held_resumes(&store);
            swept.send(()).unwrap();
        });
        let result = sweep_done.recv_timeout(Duration::from_secs(5));
        drop(busy);
        worker.join().unwrap().unwrap();
        sweep.join().unwrap();
        assert_eq!(result, Ok(()));
        assert_eq!(resume_lines(&store).len(), 1);
        assert!(matches!(
            plugin_frame(&from_bridge).body,
            FromBridge::HeldTaskResume { .. }
        ));
        assert!(matches!(
            plugin_frame(&from_bridge).body,
            FromBridge::Ack { of } if of.as_str() == "revoke"
        ));
        if snapshots {
            assert_eq!(
                hub.held_tasks.lock().unwrap().observations[AGENT].revision,
                2
            );
        }
        assert!(
            !store
                .held_task(AGENT, "t1")
                .unwrap()
                .unwrap()
                .info
                .resumable
        );
        hub.expire_held_resumes(&store);
        assert!(hub.held_tasks.lock().unwrap().pending.is_empty());
        assert_eq!(resume_lines(&store).len(), 2);
    }

    #[test]
    fn a_snapshot_superseded_while_waiting_does_not_replace_the_projection() {
        use enclos_protocol::held_task::HoldSnapshot;
        let (_dir, hub, store, _, _) = fixture();
        let (_plugin, _) = fake_plugin(
            &hub,
            vec![Capability::HeldTasks, Capability::HeldTaskDecisions],
        );
        let generation = hub.plugins.lock().unwrap()[AGENT].generation;
        let connection = hub.held_tasks.lock().unwrap().connections[AGENT].clone();
        let snapshot = |revision, tasks| HoldSnapshot {
            revision,
            observed_at: now(),
            truncated: false,
            tasks,
        };
        hub.held_task_snapshot(
            &store,
            AGENT,
            &connection,
            generation,
            snapshot(1, vec![task("t1")]),
        )
        .unwrap();

        let admission = hub.held_task_admission(AGENT);
        let fence = admission.lock().unwrap();
        let (waiting, report_waiting) = channel();
        hub.held_tasks.lock().unwrap().report_waiting_for_admission = Some(waiting);
        let worker_hub = Arc::clone(&hub);
        let worker = std::thread::spawn(move || {
            worker_hub.held_task_snapshot(
                &worker_hub.store().unwrap(),
                AGENT,
                &connection,
                generation,
                snapshot(2, vec![]),
            )
        });
        report_waiting.recv_timeout(Duration::from_secs(5)).unwrap();
        // Change the registered generation after the report's initial
        // validation, but before it can commit under the admission fence.
        hub.plugins
            .lock()
            .unwrap()
            .get_mut(AGENT)
            .unwrap()
            .generation += 1;
        drop(fence);

        assert_eq!(worker.join().unwrap().unwrap_err().0, ErrorCode::Conflict);
        assert_eq!(state(&store, "t1"), HeldTaskState::Held);
        assert_eq!(
            hub.held_tasks.lock().unwrap().observations[AGENT].revision,
            1
        );
    }

    #[test]
    fn a_resume_revoked_while_opening_the_channel_has_no_admission_side_effects() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (mut plugin, from_bridge) = reported(&hub, &rx);
        let checkpoint = Arc::new((std::sync::Barrier::new(2), std::sync::Barrier::new(2)));
        hub.held_tasks.lock().unwrap().before_open = Some(Arc::clone(&checkpoint));
        let worker_hub = Arc::clone(&hub);
        let worker = std::thread::spawn(move || {
            let store = worker_hub.store().unwrap();
            worker_hub.held_task_resume(
                &store,
                &phone,
                OWNER,
                MessageId::new("revoked-before-admission").unwrap(),
                resume("t1", 0),
            )
        });
        checkpoint.0.wait();
        // The same opaque runtime hold gets a new bridge revision when capability
        // is revoked. An in-flight request must recheck it after opening.
        let revoked = hub.held_tasks_report(&store, AGENT, vec![not_resumable("t1")]);
        checkpoint.1.wait();
        let error = worker.join().unwrap().unwrap_err();
        revoked.unwrap();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(resume_lines(&store).is_empty());
        assert!(hub.held_tasks.lock().unwrap().pending.is_empty());
        // An ACK on the same socket marks the end of the observation:
        // a mistakenly sent Resume would arrive before it.
        say(
            &mut plugin,
            "after-refusal",
            FromPlugin::HeldTasks {
                tasks: vec![not_resumable("t1")],
            },
        );
        assert!(matches!(
            plugin_frame(&from_bridge).body,
            FromBridge::Ack { of } if of.as_str() == "after-refusal"
        ));
    }

    #[test]
    fn a_report_becomes_a_card_and_a_resume_reaches_the_runtime_once() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (mut plugin, from_bridge) = fake_plugin(&hub, vec![Capability::HeldTasks]);
        say(
            &mut plugin,
            "report-1",
            FromPlugin::HeldTasks {
                tasks: vec![task("t1")],
            },
        );
        let FromBridge::Ack { of } = plugin_frame(&from_bridge).body else {
            panic!("the report is acknowledged");
        };
        assert_eq!(of.as_str(), "report-1");
        let held = card(next(&rx));
        assert_eq!(
            (held.state, held.revision, held.conversation.as_str()),
            (HeldTaskState::Held, 0, home_id(AGENT).as_str())
        );
        let ToDevice::Message(introduction) = next(&rx) else {
            panic!("the card's message");
        };
        assert_eq!(introduction.kind, "notify");
        assert_eq!(introduction.held_task, Some(HeldTaskId::new("t1").unwrap()));

        let original = MessageId::new("tap-1").unwrap();
        hub.held_task_resume(&store, &phone, OWNER, original.clone(), resume("t1", 0))
            .unwrap();
        let sent = plugin_frame(&from_bridge);
        assert_eq!(sent.id, rpc_id("phone", OWNER, &original));
        let FromBridge::HeldTaskResume {
            task,
            revision,
            person,
            device,
        } = sent.body
        else {
            panic!("a resume for the plugin");
        };
        assert_eq!(
            (
                task.as_str(),
                revision.as_str(),
                person.as_str(),
                device.as_str()
            ),
            ("t1", "e:7", OWNER, "phone"),
            "the runtime's own revision, and who asked as the bridge authenticated them"
        );
        say(
            &mut plugin,
            "resumed-1",
            FromPlugin::HeldTaskResumed { of: sent.id },
        );
        let resumed = card(next(&rx));
        assert_eq!(
            (resumed.state, resumed.revision),
            (HeldTaskState::Resumed, 1)
        );
        let ToDevice::Message(line) = next(&rx) else {
            panic!("the quiet line");
        };
        assert_eq!(
            (line.kind.as_str(), line.text.as_str()),
            ("status", "Resumed from the app: Task t1")
        );
        let answer = next(&rx);
        assert!(matches!(
            &answer,
            ToDevice::HeldTaskResult { of, held_task }
                if *of == original && held_task.state == HeldTaskState::Resumed
        ));
        // The same request again: the same answer, and the runtime is not
        // asked a second time.
        hub.held_task_resume(&store, &phone, OWNER, original.clone(), resume("t1", 0))
            .unwrap();
        assert_eq!(next(&rx), answer);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(300))
                .is_err()
        );
        // The same id for another resume is refused.
        let error = hub
            .held_task_resume(&store, &phone, OWNER, original, resume("t2", 0))
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(
            resume_lines(&store),
            ["lab/main t1 requested", "lab/main t1 confirmed"]
        );
    }

    #[test]
    fn only_the_hosts_person_resumes_a_held_card_at_its_revision() {
        let (_dir, hub, store, phone, _rx) = fixture();
        store
            .report_held_tasks(AGENT, &home_id(AGENT), &[task("t1")])
            .unwrap();
        let refused = |device: &Device, person: &str, request: ResumeRequest| {
            hub.held_task_resume(
                &store,
                device,
                person,
                MessageId::new("tap").unwrap(),
                request,
            )
            .unwrap_err()
            .code
        };
        let guest = device("guest-phone", GUEST);
        store.add_device(&guest).unwrap();
        assert_eq!(
            refused(&guest, GUEST, resume("t1", 0)),
            ErrorCode::NotAllowed
        );
        assert_eq!(refused(&phone, OWNER, resume("t1", 1)), ErrorCode::Conflict);
        assert_eq!(refused(&phone, OWNER, resume("t9", 0)), ErrorCode::NotFound);
        let elsewhere = ResumeRequest {
            agent: "lab/other".into(),
            ..resume("t1", 0)
        };
        assert_eq!(refused(&phone, OWNER, elsewhere), ErrorCode::NotFound);
        // No plugin listens: nothing can be sent.
        assert_eq!(
            refused(&phone, OWNER, resume("t1", 0)),
            ErrorCode::AgentUnavailable
        );
        // A device unpaired since it connected.
        store.remove_device(&phone.id).unwrap();
        assert_eq!(
            refused(&phone, OWNER, resume("t1", 0)),
            ErrorCode::NotAllowed
        );
        assert!(
            resume_lines(&store).is_empty(),
            "nothing was sent, nothing logged"
        );
    }

    /// ADR 0073: an answer is checked as a resume is, then logged and taken
    /// once, the card answered and sent to the person's devices; what the
    /// agent is sent reads on its own.
    #[test]
    fn only_the_hosts_person_answers_a_held_card_once_at_its_revision() {
        use enclos_protocol::held_task::HeldTaskAsk;
        let (_dir, hub, store, phone, rx) = fixture();
        let asked = HeldTask {
            ask: Some(HeldTaskAsk {
                decision: "Allow one more hour?".into(),
                blocked: "Both coding runs are used up.".into(),
                choices: vec!["Allow one fix".into(), "Keep paused".into()],
                recommended: Some(0),
                settled: false,
                asked: None,
                attachments: vec![],
            }),
            ..task("t1")
        };
        store
            .report_held_tasks(AGENT, &home_id(AGENT), &[asked])
            .unwrap();
        let answer = |device: &Device, person: &str, revision: u64, answer: HeldTaskAnswer| {
            hub.held_task_answer(
                &store,
                device,
                person,
                &MessageId::new("tap").unwrap(),
                &resume("t1", revision),
                &answer,
            )
        };
        let guest = device("guest-phone", GUEST);
        store.add_device(&guest).unwrap();
        let code = |result: Result<(ConversationId, AnswerMessage, HeldTaskInfo), ErrorBody>| {
            result.unwrap_err().code
        };
        assert_eq!(
            code(answer(&guest, GUEST, 0, HeldTaskAnswer::Agent)),
            ErrorCode::NotAllowed
        );
        assert_eq!(
            code(answer(&phone, OWNER, 1, HeldTaskAnswer::Agent)),
            ErrorCode::Conflict
        );
        assert_eq!(
            code(answer(
                &phone,
                OWNER,
                0,
                HeldTaskAnswer::Choice { index: 2 }
            )),
            ErrorCode::BadMessage
        );
        assert_eq!(
            code(answer(
                &phone,
                OWNER,
                0,
                HeldTaskAnswer::Text { text: " ".into() }
            )),
            ErrorCode::BadMessage
        );
        let lines = |store: &Store| {
            store
                .log_lines(100)
                .unwrap()
                .into_iter()
                .filter(|l| l.event == "held_task.answer")
                .map(|l| l.reason.unwrap())
                .collect::<Vec<_>>()
        };
        assert!(lines(&store).is_empty(), "nothing taken, nothing logged");

        let (conversation, said, card) =
            answer(&phone, OWNER, 0, HeldTaskAnswer::Choice { index: 0 }).unwrap();
        assert_eq!(conversation.as_str(), home_id(AGENT));
        assert_eq!(
            said.text,
            "About held task t1 \"Task t1\": Allow one more hour?\nMy answer: Allow one fix"
        );
        assert_eq!(card.state, HeldTaskState::Answered);
        assert_eq!(card.answer.as_deref(), Some("Allow one fix"));
        assert_eq!(
            lines(&store),
            ["lab/main t1 choice", "lab/main t1 choice taken"]
        );
        // The person's devices are sent the answered card.
        let sent = std::iter::from_fn(|| rx.try_recv().ok())
            .find_map(|frame| match frame {
                ToDevice::HeldTask { held_task } => Some(held_task),
                _ => None,
            })
            .unwrap();
        assert_eq!(sent.state, HeldTaskState::Answered);
        // Taken once: the same answer at the card's new revision is refused.
        assert_eq!(
            code(answer(&phone, OWNER, card.revision, HeldTaskAnswer::Agent)),
            ErrorCode::Conflict
        );
        // An answered card's board stays open: the runtime still holds it.
        assert!(
            hub.held_task_authority(&store, &phone, OWNER, &resume("t1", card.revision))
                .is_ok()
        );
        // An answer that could not be given holds the card again, logged.
        hub.held_task_unanswered(
            &store,
            &phone,
            OWNER,
            &resume("t1", card.revision),
            "choice",
            "Allow one fix",
        );
        let again = store.held_task(AGENT, "t1").unwrap().unwrap();
        assert_eq!(again.info.state, HeldTaskState::Held);
        assert_eq!(
            lines(&store).last().map(String::as_str),
            Some("lab/main t1 choice not sent")
        );
        // A resume of the card on its way: an answer is refused.
        hub.held_tasks.lock().unwrap().pending.insert(
            "held-x".into(),
            Pending {
                device: phone.id.clone(),
                person: OWNER.into(),
                noise_key: phone.noise_key.clone(),
                device_key: phone.device_key.clone(),
                connection: "c".into(),
                original: MessageId::new("tap-r").unwrap(),
                request: resume("t1", again.info.revision),
                sent: again.runtime_revision.clone(),
                started: Instant::now(),
                dispatching: false,
            },
        );
        assert_eq!(
            code(answer(
                &phone,
                OWNER,
                again.info.revision,
                HeldTaskAnswer::Agent
            )),
            ErrorCode::Conflict
        );
    }

    fn not_resumable(id: &str) -> HeldTask {
        HeldTask {
            resumable: false,
            resume: "Decide on the agent's task board.".into(),
            ..task(id)
        }
    }

    /// A card the runtime says cannot be resumed from the app: the host's
    /// person's resume of it, current, is answered `unsupported` before any
    /// channel is opened, with nothing logged, pending or changed.
    #[test]
    fn a_task_not_resumable_here_is_refused_before_the_channel_is_opened() {
        let (_dir, hub, store, phone, _rx) = fixture();
        store
            .report_held_tasks(AGENT, &home_id(AGENT), &[not_resumable("t1")])
            .unwrap();
        // `Hub::plugin` counts a generation before it opens anything, even
        // an opening that then fails: unchanged, it was not called.
        let generations = hub.generations.load(Ordering::Relaxed);
        // No plugin listens: what answers is the card, not the channel.
        let error = hub
            .held_task_resume(
                &store,
                &phone,
                OWNER,
                MessageId::new("tap").unwrap(),
                resume("t1", 0),
            )
            .unwrap_err();
        assert_eq!(
            (error.code, error.of.as_ref().map(MessageId::as_str)),
            (ErrorCode::Unsupported, Some("tap"))
        );
        assert!(error.message.contains("cannot be resumed from the app"));
        assert_eq!(hub.generations.load(Ordering::Relaxed), generations);
        assert!(hub.opening.lock().unwrap().is_empty());
        assert!(!hub.plugins.lock().unwrap().contains_key(AGENT));
        assert!(hub.held_tasks.lock().unwrap().pending.is_empty());
        assert!(resume_lines(&store).is_empty());
        let card = store.held_task(AGENT, "t1").unwrap().unwrap();
        assert_eq!(
            (
                card.info.state,
                card.info.revision,
                card.runtime_revision.as_str()
            ),
            (HeldTaskState::Held, 0, "e:7")
        );
    }

    /// Whether it can be resumed is said only to whoever may resume the card
    /// as it is: every other request is answered as before.
    #[test]
    fn a_task_not_resumable_here_is_answered_as_any_card_to_whoever_may_not_resume_it() {
        let (_dir, hub, store, phone, _rx) = fixture();
        store
            .report_held_tasks(AGENT, &home_id(AGENT), &[not_resumable("t1")])
            .unwrap();
        let answer = |device: &Device, person: &str, request: ResumeRequest| {
            hub.held_task_resume(
                &store,
                device,
                person,
                MessageId::new("tap").unwrap(),
                request,
            )
            .unwrap_err()
            .code
        };
        let guest = device("guest-phone", GUEST);
        store.add_device(&guest).unwrap();
        let unpaired = device("tablet", OWNER);
        let other_noise = Device {
            noise_key: b"another noise key".to_vec(),
            ..phone.clone()
        };
        let other_signing = Device {
            device_key: b"another signing key".to_vec(),
            ..phone.clone()
        };
        let elsewhere = ResumeRequest {
            agent: "lab/other".into(),
            ..resume("t1", 0)
        };
        assert_eq!(
            [
                answer(&guest, GUEST, resume("t1", 0)),
                answer(&unpaired, OWNER, resume("t1", 0)),
                answer(&other_noise, OWNER, resume("t1", 0)),
                answer(&other_signing, OWNER, resume("t1", 0)),
                answer(&phone, OWNER, resume("t9", 0)),
                answer(&phone, OWNER, elsewhere),
                answer(&phone, OWNER, resume("t1", 1)),
                answer(&phone, OWNER, resume("t1", 0)),
            ],
            [
                ErrorCode::NotAllowed,
                ErrorCode::NotAllowed,
                ErrorCode::NotAllowed,
                ErrorCode::NotAllowed,
                ErrorCode::NotFound,
                ErrorCode::NotFound,
                ErrorCode::Conflict,
                ErrorCode::Unsupported,
            ]
        );
        // No longer held: a conflict, as for any card.
        store
            .report_held_tasks(AGENT, &home_id(AGENT), &[])
            .unwrap();
        assert_eq!(answer(&phone, OWNER, resume("t1", 1)), ErrorCode::Conflict);
        // Held again, then the host's person changes: not theirs to resume.
        store
            .report_held_tasks(AGENT, &home_id(AGENT), &[not_resumable("t1")])
            .unwrap();
        assert_eq!(
            answer(&phone, OWNER, resume("t1", 2)),
            ErrorCode::Unsupported
        );
        store.set_host(GUEST).unwrap();
        assert_eq!(
            answer(&phone, OWNER, resume("t1", 2)),
            ErrorCode::NotAllowed
        );
        assert!(!hub.plugins.lock().unwrap().contains_key(AGENT));
        assert!(hub.held_tasks.lock().unwrap().pending.is_empty());
        assert!(resume_lines(&store).is_empty());
    }

    /// A card not resumable here in another person's Home reads, to the
    /// host's person, exactly as a card that does not exist: no oracle.
    #[test]
    fn another_persons_card_not_resumable_here_reads_as_an_unknown_one() {
        let (_dir, hub, store, phone, _rx) = fixture();
        const THEIRS: &str = "lab/theirs";
        store.ensure_home(THEIRS, GUEST, true).unwrap();
        store
            .report_held_tasks(THEIRS, &home_id(THEIRS), &[not_resumable("t1")])
            .unwrap();
        let theirs = store.held_task(THEIRS, "t1").unwrap().unwrap();
        assert_eq!(
            (theirs.owner.as_str(), theirs.info.resumable),
            (GUEST, false)
        );
        let generations = hub.generations.load(Ordering::Relaxed);
        let answer = |request: ResumeRequest| {
            hub.held_task_resume(
                &store,
                &phone,
                OWNER,
                MessageId::new("tap").unwrap(),
                request,
            )
            .unwrap_err()
        };
        let other = answer(ResumeRequest {
            agent: THEIRS.into(),
            ..resume("t1", 0)
        });
        let unknown = answer(resume("t9", 0));
        assert_eq!(other.code, ErrorCode::NotFound);
        assert_eq!(other, unknown);
        assert_eq!(hub.generations.load(Ordering::Relaxed), generations);
        assert!(hub.held_tasks.lock().unwrap().pending.is_empty());
        assert!(resume_lines(&store).is_empty());
        assert_eq!(store.held_task(THEIRS, "t1").unwrap().unwrap(), theirs);
    }

    /// Writes `line` to the bridge as the plugin, as it is: what `say`
    /// cannot, a message the protocol's types would not make.
    fn say_raw(writer: &mut UnixStream, line: &serde_json::Value) {
        writer.write_all(format!("{line}\n").as_bytes()).unwrap();
    }

    /// A report whose `resumable` is not a JSON boolean is refused whole,
    /// on the socket, answered to its id: the card already held stays as it
    /// was, nothing is released, and a valid report after it is read.
    #[test]
    fn a_report_whose_resumable_is_not_a_boolean_is_refused_and_releases_nothing() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (mut plugin, from_bridge) = fake_plugin(&hub, vec![Capability::HeldTasks]);
        say(
            &mut plugin,
            "report-1",
            FromPlugin::HeldTasks {
                tasks: vec![not_resumable("t1")],
            },
        );
        plugin_frame(&from_bridge);
        assert!(!card(next(&rx)).resumable);
        next(&rx);
        let before = store.held_task(AGENT, "t1").unwrap().unwrap();
        let seq = store.newest_seq().unwrap();
        for (n, bad) in [
            serde_json::Value::Null,
            serde_json::json!("false"),
            serde_json::json!("true"),
            serde_json::json!(0),
            serde_json::json!(1),
            serde_json::json!({}),
            serde_json::json!([]),
            serde_json::json!([false]),
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("bad-{n}");
            let mut listed = serde_json::to_value(not_resumable("t1")).unwrap();
            listed["resumable"] = bad.clone();
            say_raw(
                &mut plugin,
                &serde_json::json!({"v": 1, "id": id, "type": "held_tasks", "tasks": [listed]}),
            );
            let answer = plugin_frame(&from_bridge);
            let FromBridge::Error(error) = answer.body else {
                panic!("{bad}: refused, not {:?}", answer.body);
            };
            assert_eq!(
                (error.of.as_ref().map(MessageId::as_str), error.code),
                (Some(id.as_str()), ErrorCode::BadMessage),
                "{bad}"
            );
            assert_eq!(
                store.held_task(AGENT, "t1").unwrap().unwrap(),
                before,
                "{bad}"
            );
            assert_eq!(store.newest_seq().unwrap(), seq, "{bad}: no history");
            assert!(rx.try_recv().is_err(), "{bad}: no device heard of it");
        }
        assert_eq!(store.held_tasks_for(OWNER).unwrap(), [before]);
        // A valid report after them is read: the same task, held anew.
        say(
            &mut plugin,
            "report-2",
            FromPlugin::HeldTasks {
                tasks: vec![HeldTask {
                    reason: "Blocked again".into(),
                    revision: HeldTaskRevision::new("e:8").unwrap(),
                    ..task("t1")
                }],
            },
        );
        assert!(matches!(
            plugin_frame(&from_bridge).body,
            FromBridge::Ack { ref of } if of.as_str() == "report-2"
        ));
        let changed = card(next(&rx));
        assert_eq!(
            (
                changed.state,
                changed.revision,
                changed.resumable,
                changed.reason.as_str()
            ),
            (HeldTaskState::Held, 1, true, "Blocked again")
        );
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
        assert_eq!(store.newest_seq().unwrap(), seq);
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 1),
        )
        .unwrap();
        assert!(matches!(
            plugin_frame(&from_bridge).body,
            FromBridge::HeldTaskResume { ref revision, .. } if revision.as_str() == "e:8"
        ));
    }

    /// Only `resumable` changes, at the same runtime revision: the card is
    /// sent once each way with the bridge's revision advanced, with no
    /// message, and the same report again sends nothing.
    #[test]
    fn a_change_of_resumable_alone_is_sent_once_each_way_with_no_message() {
        let (_dir, hub, store, _phone, rx) = fixture();
        let (mut plugin, from_bridge) = reported(&hub, &rx);
        let seq = store.newest_seq().unwrap();
        for (n, (resumable, revision)) in [(false, 1), (true, 2)].into_iter().enumerate() {
            let listed = HeldTask {
                resumable,
                ..task("t1")
            };
            for again in 0..2 {
                let id = format!("report-{n}-{again}");
                say(
                    &mut plugin,
                    &id,
                    FromPlugin::HeldTasks {
                        tasks: vec![listed.clone()],
                    },
                );
                assert!(matches!(
                    plugin_frame(&from_bridge).body,
                    FromBridge::Ack { ref of } if *of.as_str() == id
                ));
                if again == 0 {
                    let changed = card(next(&rx));
                    assert_eq!(
                        (changed.resumable, changed.revision, changed.state),
                        (resumable, revision, HeldTaskState::Held)
                    );
                }
                assert!(
                    rx.recv_timeout(Duration::from_millis(200)).is_err(),
                    "{id}: no message, and a repeat sends nothing"
                );
                let stored = store.held_task(AGENT, "t1").unwrap().unwrap();
                assert_eq!(
                    (
                        stored.info.resumable,
                        stored.info.revision,
                        stored.runtime_revision.as_str()
                    ),
                    (resumable, revision, "e:7")
                );
                assert_eq!(store.newest_seq().unwrap(), seq, "{id}: no history");
            }
        }
    }

    /// A card that turned not resumable while its resume ran: the result,
    /// and the same request's replay, carry `resumable: false` on the wire.
    #[test]
    fn a_result_and_its_replay_carry_a_card_that_is_not_resumable() {
        use enclos_protocol::device::decode_to_device;
        let (_dir, hub, store, phone, rx) = fixture();
        let (mut plugin, from_bridge) = reported(&hub, &rx);
        let original = MessageId::new("tap").unwrap();
        hub.held_task_resume(&store, &phone, OWNER, original.clone(), resume("t1", 0))
            .unwrap();
        let sent = plugin_frame(&from_bridge);
        say(
            &mut plugin,
            "report-2",
            FromPlugin::HeldTasks {
                tasks: vec![HeldTask {
                    resumable: false,
                    ..task("t1")
                }],
            },
        );
        plugin_frame(&from_bridge);
        assert!(!card(next(&rx)).resumable);
        say(
            &mut plugin,
            "resumed",
            FromPlugin::HeldTaskResumed { of: sent.id },
        );
        let resumed = card(next(&rx));
        assert_eq!(
            (resumed.state, resumed.revision, resumed.resumable),
            (HeldTaskState::Resumed, 2, false)
        );
        let ToDevice::Message(_) = next(&rx) else {
            panic!("the quiet line");
        };
        let answer = next(&rx);
        assert!(matches!(&answer, ToDevice::HeldTaskResult { of, .. } if *of == original));
        let on_the_wire = |answer: &ToDevice| {
            let line = encode_line(&Envelope::new(
                MessageId::new("out").unwrap(),
                answer.clone(),
            ));
            let value: serde_json::Value = serde_json::from_slice(&line).unwrap();
            assert_eq!(value["held_task"]["resumable"], false, "{value}");
            assert_eq!(decode_to_device(&line).unwrap().body, *answer);
        };
        on_the_wire(&answer);
        hub.held_task_resume(&store, &phone, OWNER, original, resume("t1", 0))
            .unwrap();
        let replay = next(&rx);
        assert_eq!(replay, answer);
        on_the_wire(&replay);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
    }

    /// From the plugin's JSON to a reopened store, a task not resumable
    /// here stays so at every step, cut to the bridge's bounds.
    #[test]
    fn a_task_not_resumable_here_stays_so_and_bounded_from_its_report_to_a_reopened_store() {
        let (dir, hub, store, _phone, rx) = fixture();
        let mut listed = serde_json::to_value(not_resumable("t1")).unwrap();
        listed["title"] = format!("Pay \u{202E}gpj.exe{}", "x".repeat(500)).into();
        listed["resume"] = format!("Decide\u{200B} on the\nboard {}", "y".repeat(500)).into();
        listed["resumable"] = false.into();
        let line =
            serde_json::json!({"v": 1, "id": "report-1", "type": "held_tasks", "tasks": [listed]});
        let bounded = |title: &str, resume: &str, resumable: bool, at: &str| {
            assert!(!resumable, "{at}");
            assert!(
                title.chars().count() <= enclos_protocol::held_task::MAX_TITLE_CHARS,
                "{at}"
            );
            assert!(
                resume.chars().count() <= enclos_protocol::held_task::MAX_RESUME_CHARS,
                "{at}"
            );
            for text in [title, resume] {
                assert!(
                    !text.contains(['\u{202E}', '\u{200B}', '\n']),
                    "{at}: {text:?}"
                );
            }
        };
        // Decoded.
        let FromPlugin::HeldTasks { tasks } = decode_from_plugin(line.to_string().as_bytes())
            .unwrap()
            .body
        else {
            panic!("a report");
        };
        assert!(!tasks[0].resumable);
        // Accepted.
        let accepted = accept(tasks).unwrap();
        bounded(
            &accepted[0].title,
            &accepted[0].resume,
            accepted[0].resumable,
            "accepted",
        );
        // Through the socket, stored and sent.
        let (mut plugin, from_bridge) = fake_plugin(&hub, vec![Capability::HeldTasks]);
        say_raw(&mut plugin, &line);
        assert!(matches!(
            plugin_frame(&from_bridge).body,
            FromBridge::Ack { .. }
        ));
        let sent = card(next(&rx));
        bounded(&sent.title, &sent.resume, sent.resumable, "sent");
        assert_eq!(
            (sent.title.as_str(), sent.resume.as_str()),
            (accepted[0].title.as_str(), accepted[0].resume.as_str())
        );
        // Read again from the database by a store opened afresh.
        drop(store);
        let reopened = Store::open(&dir.path().join("app.db")).unwrap();
        let stored = reopened.held_task(AGENT, "t1").unwrap().unwrap();
        bounded(
            &stored.info.title,
            &stored.info.resume,
            stored.info.resumable,
            "reopened",
        );
        assert_eq!(stored.info, sent);
        assert_eq!(reopened.held_tasks_for(OWNER).unwrap()[0].info, sent);
    }

    /// With the channel connected, a task it reports as not resumable here
    /// is not sent to it; one it reports resumable, or says nothing of, is,
    /// once.
    #[test]
    fn a_connected_channel_is_sent_only_the_resume_of_a_resumable_task() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (mut plugin, from_bridge) = fake_plugin(&hub, vec![Capability::HeldTasks]);
        // t2 as an older plugin lists it: with no `resumable` at all.
        let mut silent = serde_json::to_value(task("t2")).unwrap();
        assert_eq!(
            silent.as_object_mut().unwrap().remove("resumable"),
            Some(true.into())
        );
        say_raw(
            &mut plugin,
            &serde_json::json!({"v": 1, "id": "report-1", "type": "held_tasks",
                "tasks": [serde_json::to_value(not_resumable("t1")).unwrap(), silent]}),
        );
        assert!(matches!(
            plugin_frame(&from_bridge).body,
            FromBridge::Ack { .. }
        ));
        let first = card(next(&rx));
        assert!(!first.resumable);
        let ToDevice::Message(introduction) = next(&rx) else {
            panic!("the card's message");
        };
        assert_eq!(
            introduction.text,
            "Held task: Task t1\nGave up after 3 failures\nDecide on the agent's task board."
        );
        assert!(card(next(&rx)).resumable);
        next(&rx);
        let error = hub
            .held_task_resume(
                &store,
                &phone,
                OWNER,
                MessageId::new("tap-1").unwrap(),
                resume("t1", 0),
            )
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(300))
                .is_err(),
            "nothing reaches the runtime"
        );
        // The same request again: the same answer, still nothing sent.
        let again = hub
            .held_task_resume(
                &store,
                &phone,
                OWNER,
                MessageId::new("tap-1").unwrap(),
                resume("t1", 0),
            )
            .unwrap_err();
        assert_eq!(again.code, ErrorCode::Unsupported);
        // A resumable task's resume is sent, once.
        let original = MessageId::new("tap-2").unwrap();
        hub.held_task_resume(&store, &phone, OWNER, original.clone(), resume("t2", 0))
            .unwrap();
        let sent = plugin_frame(&from_bridge);
        assert_eq!(sent.id, rpc_id("phone", OWNER, &original));
        assert!(matches!(
            sent.body,
            FromBridge::HeldTaskResume { ref task, .. } if task.as_str() == "t2"
        ));
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(300))
                .is_err()
        );
        assert_eq!(resume_lines(&store), ["lab/main t2 requested"]);
        assert_eq!(
            state(&store, "t1"),
            HeldTaskState::Held,
            "the card not resumable here is as it was"
        );
    }

    #[test]
    fn the_runtimes_refusal_reaches_the_device_and_a_lost_answer_is_unconfirmed() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (mut plugin, from_bridge) = reported(&hub, &rx);
        let first = MessageId::new("tap-1").unwrap();
        hub.held_task_resume(&store, &phone, OWNER, first.clone(), resume("t1", 0))
            .unwrap();
        let sent = plugin_frame(&from_bridge);
        say(
            &mut plugin,
            "refused-1",
            FromPlugin::Error(ErrorBody {
                of: Some(sent.id),
                code: ErrorCode::Conflict,
                message: "no longer blocked".into(),
            }),
        );
        let ToDevice::Error(error) = next(&rx) else {
            panic!("the runtime's refusal");
        };
        assert_eq!((error.of, error.code), (Some(first), ErrorCode::Conflict));

        let second = MessageId::new("tap-2").unwrap();
        hub.held_task_resume(&store, &phone, OWNER, second.clone(), resume("t1", 0))
            .unwrap();
        plugin_frame(&from_bridge);
        let connection = hub.held_tasks.lock().unwrap().connections[AGENT].clone();
        hub.held_task_disconnected(&store, AGENT, &connection);
        let ToDevice::Error(error) = next(&rx) else {
            panic!("an unconfirmed resume");
        };
        assert_eq!(
            (error.of, error.code),
            (Some(second), ErrorCode::Unconfirmed)
        );
        // Still held: neither outcome changed the card.
        assert_eq!(
            store.held_task(AGENT, "t1").unwrap().unwrap().info.state,
            HeldTaskState::Held
        );
        assert_eq!(
            resume_lines(&store),
            [
                "lab/main t1 requested",
                "lab/main t1 answered conflict",
                "lab/main t1 requested",
                "lab/main t1 unknown: disconnected"
            ]
        );
    }

    #[test]
    fn a_resume_the_runtime_leaves_unanswered_times_out_unconfirmed() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge) = reported(&hub, &rx);
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        plugin_frame(&from_bridge);
        for pending in hub.held_tasks.lock().unwrap().pending.values_mut() {
            pending.started -= TIMEOUT;
        }
        hub.expire_held_resumes(&store);
        let ToDevice::Error(error) = next(&rx) else {
            panic!("an unconfirmed resume");
        };
        assert_eq!(error.code, ErrorCode::Unconfirmed);
        assert_eq!(
            resume_lines(&store).last().unwrap(),
            "lab/main t1 unknown: timed out"
        );
    }

    #[test]
    fn a_channel_without_held_tasks_expires_its_cards_and_cannot_report() {
        let (_dir, hub, store, _phone, rx) = fixture();
        let changes = store
            .report_held_tasks(AGENT, &home_id(AGENT), &[task("t1")])
            .unwrap();
        assert_eq!(changes.len(), 1);
        let (mut plugin, from_bridge) = fake_plugin(&hub, vec![Capability::Typing]);
        let expired = card(next(&rx));
        assert_eq!(
            (expired.state, expired.revision),
            (HeldTaskState::Expired, 1)
        );
        let ToDevice::Message(line) = next(&rx) else {
            panic!("the quiet line");
        };
        assert!(line.text.starts_with("No longer tracked: Task t1."));
        say(
            &mut plugin,
            "report-1",
            FromPlugin::HeldTasks {
                tasks: vec![task("t2")],
            },
        );
        let FromBridge::Error(error) = plugin_frame(&from_bridge).body else {
            panic!("a report refused");
        };
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert!(store.held_task(AGENT, "t2").unwrap().is_none());
    }

    #[test]
    fn a_report_beyond_the_bound_or_naming_a_task_twice_changes_nothing() {
        let (_dir, hub, store, _phone, rx) = fixture();
        let (mut plugin, from_bridge) = reported(&hub, &rx);
        say(
            &mut plugin,
            "twice",
            FromPlugin::HeldTasks {
                tasks: vec![task("t1"), task("t1")],
            },
        );
        let FromBridge::Error(error) = plugin_frame(&from_bridge).body else {
            panic!("refused");
        };
        assert_eq!(error.code, ErrorCode::BadMessage);
        let many = (0..=enclos_protocol::held_task::MAX_HELD_TASKS)
            .map(|n| task(&format!("t{n}")))
            .collect();
        say(&mut plugin, "many", FromPlugin::HeldTasks { tasks: many });
        let FromBridge::Error(error) = plugin_frame(&from_bridge).body else {
            panic!("refused");
        };
        assert_eq!(error.code, ErrorCode::BadMessage);
        // The card held before either report is as it was, and no device
        // heard of a change.
        let kept = store.held_tasks_for(OWNER).unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(
            (kept[0].info.task.as_str(), kept[0].info.revision),
            ("t1", 0)
        );
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
    }

    fn held_task_device_session(
        hub: &Arc<Hub>,
        phone: Device,
        rx: Receiver<ToDevice>,
    ) -> (
        tungstenite::WebSocket<std::net::TcpStream>,
        enclos_protocol::noise::Session,
        std::thread::JoinHandle<Result<(), String>>,
    ) {
        use enclos_protocol::noise::{Initiator, Responder, generate_keypair};
        let bridge_key = generate_keypair().unwrap();
        let device_key = generate_keypair().unwrap();
        let mut initiator = Initiator::new(&device_key.private, &bridge_key.public).unwrap();
        let mut responder = Responder::new(&bridge_key.private).unwrap();
        responder.read_hello(&initiator.hello().unwrap()).unwrap();
        let (answer, bridge_session) = responder.answer().unwrap();
        let device_session = initiator.finish(&answer).unwrap();
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server_hub = Arc::clone(hub);
        let thread = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let socket = tungstenite::accept(stream).unwrap();
            let mut link = Link {
                socket,
                session: bridge_session,
                heard: std::time::Instant::now(),
                scoped_approvals: false,
                task_events: false,
                pause_state: false,
                pause_subset: false,
                held_tasks_sync: false,
                held_task_attachments: false,
                verified_preview: false,
            };
            let store = server_hub.store().unwrap();
            run_session(&server_hub, &store, &mut link, &phone, OWNER, &rx)
        });
        let stream = std::net::TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (socket, _) = tungstenite::client(format!("ws://{address}"), stream).unwrap();
        (socket, device_session, thread)
    }

    #[test]
    fn held_task_answers_use_conversation_messages_despite_source_advertisements() {
        use enclos_protocol::device::decode_to_device;
        use enclos_protocol::feature_progress::Availability;
        use enclos_protocol::held_task::{DecisionOwner, HoldEpisode, HoldSnapshot};

        let (_dir, hub, store, phone, rx) = fixture();
        store.set_quiet_decisions(&phone.id, true).unwrap();
        let (mut plugin, replies) = fake_plugin(
            &hub,
            vec![
                Capability::HeldTasks,
                Capability::HeldTaskDecisions,
                Capability::HoldEpisodes,
                Capability::HoldAnswerChoice,
                Capability::HoldAnswerText,
                Capability::HoldAnswerAgent,
            ],
        );
        let mut held = task("decision");
        held.decision_owner = Some(DecisionOwner::Person);
        held.episode = Some(Ok(HoldEpisode {
            id: HeldTaskRevision::new("source-episode").unwrap(),
            started_at: now(),
            reminder_eligible: false,
        }));
        say(
            &mut plugin,
            "snapshot",
            FromPlugin::HeldTaskSnapshot(HoldSnapshot {
                revision: 1,
                observed_at: now(),
                truncated: false,
                tasks: vec![held],
            }),
        );
        assert!(matches!(
            plugin_frame(&replies).body,
            FromBridge::Ack { .. }
        ));
        assert!(matches!(
            hub.held_task_status(&store, &phone, OWNER, MessageId::new("status").unwrap(), AGENT.into()),
            ToDevice::HeldTaskStatus { availability: Availability::Current, episodes: true, answer_forms, .. }
                if answer_forms.is_empty()
        ));

        let (mut socket, mut session, thread) = held_task_device_session(&hub, phone, rx);
        let id = MessageId::new("answer").unwrap();
        let message = encode_line(&Envelope::new(
            id.clone(),
            FromDevice::HeldTaskAnswer {
                agent: AGENT.into(),
                task: HeldTaskId::new("decision").unwrap(),
                revision: 0,
                answer: HeldTaskAnswer::Text {
                    text: "Proceed with the draft".into(),
                },
            },
        ));
        socket
            .send(Message::Binary(session.encrypt(&message).unwrap().into()))
            .unwrap();
        let result = loop {
            let Message::Binary(encoded) = socket.read().unwrap() else {
                panic!("expected an encrypted device message");
            };
            let frame = decode_to_device(&session.decrypt(&encoded).unwrap())
                .unwrap()
                .body;
            if matches!(
                frame,
                ToDevice::HeldTaskResult { .. } | ToDevice::Error(_) | ToDevice::Ack { .. }
            ) {
                break frame;
            }
        };
        assert!(matches!(result, ToDevice::HeldTaskResult { of, held_task }
            if of == id && held_task.state == HeldTaskState::Answered));
        let frame = plugin_frame(&replies);
        assert!(
            matches!(&frame.body, FromBridge::MessageIn { conversation, text, .. }
            if conversation.as_str() == home_id(AGENT)
                && text == "About held task decision \"Task decision\"\nMy answer: Proceed with the draft"),
            "unexpected plugin frame: {:?}",
            frame.body
        );
        assert!(
            !store
                .held_task(AGENT, "decision")
                .unwrap()
                .unwrap()
                .prior_answer_unresolved
        );
        assert!(replies.try_recv().is_err());
        socket.close(None).unwrap();
        assert_eq!(thread.join().unwrap(), Err("closed".into()));
    }

    #[test]
    fn held_task_guard_keeps_immediate_push_and_blocks_reminders() {
        use enclos_protocol::held_task::{DecisionOwner, HoldEpisode, HoldSnapshot};

        let (_dir, mut hub, store, legacy, _) = fixture();
        let quiet = device("quiet", OWNER);
        store.add_device(&quiet).unwrap();
        store.set_quiet_decisions(&quiet.id, true).unwrap();
        for device in [&legacy, &quiet] {
            store.set_push_token(&device.id, "synthetic-token").unwrap();
        }
        let (pusher, jobs) = crate::bridge::push::Pusher::queued();
        Arc::get_mut(&mut hub).unwrap().push = Some((pusher, "synthetic-host".into()));
        hub.devices.lock().unwrap().clear();
        let (mut plugin, replies) = fake_plugin(
            &hub,
            vec![
                Capability::HeldTasks,
                Capability::HeldTaskDecisions,
                Capability::HoldEpisodes,
                Capability::HoldReminders,
            ],
        );

        let home = home_id(AGENT);
        let mut guarded = task("guarded");
        store
            .report_held_tasks(AGENT, &home, std::slice::from_ref(&guarded))
            .unwrap();
        store.db.execute(
            "UPDATE held_tasks SET conditional_answer_revision='e:7', conditional_answer_episode='old-episode' WHERE agent=?1 AND task='guarded'",
            [AGENT],
        ).unwrap();
        store.report_held_tasks(AGENT, &home, &[]).unwrap();

        let observed_at = now();
        let mut control = task("control");
        for held in [&mut guarded, &mut control] {
            held.decision_owner = Some(DecisionOwner::Person);
            held.episode = Some(Ok(HoldEpisode {
                id: HeldTaskRevision::new("new-episode").unwrap(),
                started_at: observed_at - REMINDER_GRACE.as_secs() as i64,
                reminder_eligible: true,
            }));
        }
        guarded.revision = HeldTaskRevision::new("e:8").unwrap();
        say(
            &mut plugin,
            "new-holds",
            FromPlugin::HeldTaskSnapshot(HoldSnapshot {
                revision: 1,
                observed_at,
                truncated: false,
                tasks: vec![guarded, control],
            }),
        );
        assert!(matches!(
            plugin_frame(&replies).body,
            FromBridge::Ack { .. }
        ));
        assert!(
            store
                .held_task(AGENT, "guarded")
                .unwrap()
                .unwrap()
                .prior_answer_unresolved
        );

        let guarded_seq = store.held_notice_seq(&home, "guarded").unwrap().unwrap();
        let control_seq = store.held_notice_seq(&home, "control").unwrap().unwrap();
        let mut pushed = Vec::new();
        for job in jobs.try_iter() {
            assert_eq!(job.device, legacy.id);
            assert!(job.decision_is_current.as_ref().unwrap()());
            pushed.push(job.seq);
        }
        pushed.sort_unstable();
        assert_eq!(
            pushed,
            [guarded_seq.min(control_seq), guarded_seq.max(control_seq)]
        );

        // Make both snapshot candidates due without waiting for the grace period.
        {
            let mut requests = hub.held_tasks.lock().unwrap();
            let observation = requests.observations[AGENT];
            let candidates = requests.reminder_candidates.get_mut(AGENT).unwrap();
            for task in ["guarded", "control"] {
                let candidate = candidates.get_mut(task).unwrap();
                candidate.first_seen = observation.received_at - REMINDER_GRACE;
                assert!(reminder_due(candidate, observation));
            }
        }
        hub.remind_held(&store, AGENT).unwrap();
        let reminder = jobs.try_recv().unwrap();
        assert_eq!(reminder.device, quiet.id);
        assert_eq!(reminder.seq, control_seq);
        assert_eq!(reminder.preview, DECISION_PREVIEW);
        assert!(reminder.decision_is_current.unwrap()());
        assert!(jobs.try_recv().is_err());
    }

    #[test]
    fn held_task_guard_survives_projection_changes_and_restart() {
        use enclos_protocol::held_task::{DecisionOwner, HoldEpisode};

        let (dir, hub, store, phone, _) = fixture();
        let home = home_id(AGENT);
        let mut held = task("guarded");
        held.decision_owner = Some(DecisionOwner::Person);
        held.episode = Some(Ok(HoldEpisode {
            id: HeldTaskRevision::new("old-episode").unwrap(),
            started_at: now(),
            reminder_eligible: false,
        }));
        store
            .project_held_tasks(AGENT, &home, &[held.clone()], false)
            .unwrap();
        store.db.execute(
            "UPDATE held_tasks SET conditional_answer_revision='e:7', conditional_answer_episode='old-episode' WHERE agent=?1 AND task='guarded'",
            [AGENT],
        ).unwrap();

        // Projection continues even while the earlier answer is unresolved.
        held.revision = HeldTaskRevision::new("e:8").unwrap();
        held.episode.as_mut().unwrap().as_mut().unwrap().id =
            HeldTaskRevision::new("new-episode").unwrap();
        store
            .project_held_tasks(AGENT, &home, &[held.clone()], false)
            .unwrap();
        store.project_held_tasks(AGENT, &home, &[], false).unwrap();
        held.decision_owner = None;
        held.episode = None;
        store.report_held_tasks(AGENT, &home, &[held]).unwrap();
        drop(store);
        drop(hub);

        let restarted = test_hub(dir.path());
        let store = restarted.store().unwrap();
        let (revision, episode): (String, String) = store.db.query_row(
            "SELECT conditional_answer_revision, conditional_answer_episode FROM held_tasks WHERE agent=?1 AND task='guarded'",
            [AGENT],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        assert_eq!(
            (revision.as_str(), episode.as_str()),
            ("e:7", "old-episode")
        );
        let card = store.held_task(AGENT, "guarded").unwrap().unwrap();
        assert_eq!(card.info.state, HeldTaskState::Held);
        let request = resume("guarded", card.info.revision);
        let id = MessageId::new("replayed-answer").unwrap();
        let guest = device("guest", GUEST);
        store.add_device(&guest).unwrap();
        assert_eq!(
            restarted
                .held_task_answer(&store, &guest, GUEST, &id, &request, &HeldTaskAnswer::Agent)
                .unwrap_err()
                .code,
            ErrorCode::NotAllowed
        );
        let answer = restarted
            .held_task_answer(&store, &phone, OWNER, &id, &request, &HeldTaskAnswer::Agent)
            .unwrap_err();
        let resume = restarted
            .held_task_resume(&store, &phone, OWNER, id, request)
            .unwrap_err();
        assert_eq!(answer.code, ErrorCode::Unconfirmed);
        assert_eq!(resume.code, ErrorCode::Unconfirmed);
        assert_eq!(
            answer.message,
            "The outcome of an earlier answer is unknown. Nothing new was sent."
        );
        assert_eq!(answer.message, resume.message);
        assert!(
            store.log_lines(100).unwrap().iter().all(|line| !matches!(
                line.event.as_str(),
                "held_task.answer" | "held_task.resume"
            ))
        );
    }

    #[test]
    fn a_sync_sends_held_cards_past_since_and_each_cards_state_before_its_lines() {
        use enclos_protocol::device::decode_to_device;
        let (_dir, hub, store, phone, rx) = fixture();
        let home = home_id(AGENT);
        // t2 is not resumable from the app: its card says so at every sync.
        store
            .report_held_tasks(AGENT, &home, &[task("t1"), not_resumable("t2")])
            .unwrap();
        let introduced = store.newest_seq().unwrap();
        // t1 is no longer held: its quiet line comes after `introduced`.
        store
            .report_held_tasks(AGENT, &home, &[not_resumable("t2")])
            .unwrap();
        let newest = store.newest_seq().unwrap();
        let (mut socket, mut device_session, thread) = held_task_device_session(&hub, phone, rx);
        let mut sync = |since| {
            let message = encode_line(&Envelope::new(
                MessageId::new(format!("sync-{since}")).unwrap(),
                FromDevice::Sync {
                    since,
                    open_items: false,
                },
            ));
            socket
                .send(Message::Binary(
                    device_session.encrypt(&message).unwrap().into(),
                ))
                .unwrap();
            let mut messages = vec![];
            loop {
                let Message::Binary(encoded) = socket.read().unwrap() else {
                    panic!("encrypted device message")
                };
                let decoded = decode_to_device(&device_session.decrypt(&encoded).unwrap())
                    .unwrap()
                    .body;
                let done = matches!(decoded, ToDevice::Synced { .. });
                messages.push(decoded);
                if done {
                    break;
                }
            }
            messages
        };
        let after = sync(introduced);
        let held = |messages: &[ToDevice]| -> Vec<(String, bool)> {
            messages
                .iter()
                .filter_map(|m| match m {
                    ToDevice::HeldTask { held_task } if held_task.state == HeldTaskState::Held => {
                        Some((held_task.task.as_str().to_owned(), held_task.resumable))
                    }
                    _ => None,
                })
                .collect()
        };
        assert_eq!(
            held(&after),
            [("t2".to_owned(), false)],
            "a held card, though its message predates since"
        );
        // The highest since: nothing new, and still the held card, as it is.
        let latest = sync(newest);
        assert_eq!(held(&latest), [("t2".to_owned(), false)]);
        assert!(
            !latest.iter().any(|m| matches!(m, ToDevice::Message(_))),
            "no line past the newest"
        );
        let line = after
            .iter()
            .position(|m| matches!(m, ToDevice::Message(m) if m.kind == "status"))
            .unwrap();
        assert!(matches!(
            &after[line - 1],
            ToDevice::HeldTask { held_task }
                if held_task.task.as_str() == "t1" && held_task.state == HeldTaskState::Released
        ));
        let all = sync(0);
        let mut linked = 0;
        for (index, message) in all.iter().enumerate() {
            if let ToDevice::Message(message) = message
                && let Some(task) = &message.held_task
            {
                linked += 1;
                assert!(
                    matches!(&all[index - 1], ToDevice::HeldTask { held_task } if held_task.task == *task),
                    "each line comes after its card's state"
                );
                if task.as_str() == "t2" {
                    // Its card, before it, is not resumable, and its text
                    // offers no Resume.
                    assert!(
                        matches!(&all[index - 1], ToDevice::HeldTask { held_task } if !held_task.resumable)
                    );
                    assert_eq!(
                        message.text,
                        "Held task: Task t2\nGave up after 3 failures\nDecide on the agent's task board."
                    );
                }
            }
        }
        assert_eq!(linked, 3, "two holds and one release");
        socket.close(None).unwrap();
        assert_eq!(thread.join().unwrap(), Err("closed".into()));
    }

    #[test]
    fn the_bridge_cuts_what_the_sandbox_sent_before_storing_it() {
        let (_dir, hub, store, _phone, rx) = fixture();
        let (mut plugin, from_bridge) = fake_plugin(&hub, vec![Capability::HeldTasks]);
        let sneaky = HeldTask {
            title: format!("Pay \u{202E}gpj.exe{}", "x".repeat(500)),
            ..task("t1")
        };
        say(
            &mut plugin,
            "report",
            FromPlugin::HeldTasks {
                tasks: vec![sneaky],
            },
        );
        plugin_frame(&from_bridge);
        let held = card(next(&rx));
        assert!(!enclos_protocol::visible::has_hidden(&held.title, false));
        assert_eq!(
            held.title.chars().count(),
            enclos_protocol::held_task::MAX_TITLE_CHARS
        );
        assert_eq!(
            store.held_tasks_for(OWNER).unwrap()[0].info.title,
            held.title
        );
    }

    fn state(store: &Store, task: &str) -> HeldTaskState {
        store.held_task(AGENT, task).unwrap().unwrap().info.state
    }

    /// Makes the bridge's database refuse to change held cards, as a full
    /// disk would, until [`unblock_writes`].
    fn block_writes(hub: &Hub) {
        rusqlite::Connection::open(&hub.store_path)
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER held_full BEFORE UPDATE ON held_tasks BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            )
            .unwrap();
    }

    fn unblock_writes(hub: &Hub) {
        rusqlite::Connection::open(&hub.store_path)
            .unwrap()
            .execute_batch("DROP TRIGGER held_full;")
            .unwrap();
    }

    fn break_table(hub: &Hub, table: &str) {
        rusqlite::Connection::open(&hub.store_path)
            .unwrap()
            .execute_batch(&format!(
                "PRAGMA foreign_keys = OFF; DROP TABLE {table}; CREATE TABLE {table} (broken INTEGER);"
            ))
            .unwrap();
    }

    #[test]
    fn a_channel_that_reconnects_with_held_tasks_expires_nothing() {
        let (_dir, hub, store, _phone, rx) = fixture();
        store
            .report_held_tasks(AGENT, &home_id(AGENT), &[task("t1")])
            .unwrap();
        let (_plugin, _from_bridge) = fake_plugin(&hub, vec![Capability::HeldTasks]);
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        let card = store.held_task(AGENT, "t1").unwrap().unwrap().info;
        assert_eq!((card.state, card.revision), (HeldTaskState::Held, 0));
    }

    #[test]
    fn a_confirmation_from_another_agent_or_an_old_connection_changes_nothing() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge) = reported(&hub, &rx);
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        let sent = plugin_frame(&from_bridge).id;
        let connection = hub.held_tasks.lock().unwrap().connections[AGENT].clone();
        hub.held_task_resumed(&store, "lab/other", &connection, &sent);
        hub.held_task_resumed(&store, AGENT, "an-old-connection", &sent);
        let forged = ErrorBody {
            of: Some(sent.clone()),
            code: ErrorCode::Conflict,
            message: "forged".into(),
        };
        assert!(!hub.held_task_error(&store, "lab/other", &connection, &forged));
        assert!(!hub.held_task_error(&store, AGENT, "an-old-connection", &forged));
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
        assert_eq!(state(&store, "t1"), HeldTaskState::Held);
        // The real one still settles it.
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        assert_eq!(state(&store, "t1"), HeldTaskState::Resumed);
    }

    #[test]
    fn cards_reach_only_the_home_owners_paired_devices() {
        let (_dir, hub, store, _phone, rx) = fixture();
        let guest = device("guest-phone", GUEST);
        store.add_device(&guest).unwrap();
        let (guest_tx, guest_rx) = channel();
        let (unpaired_tx, unpaired_rx) = channel();
        let (second_tx, second_rx) = channel();
        let second = device("tablet", OWNER);
        store.add_device(&second).unwrap();
        {
            let mut devices = hub.devices.lock().unwrap();
            devices.insert(guest.id.clone(), (GUEST.into(), guest_tx.into(), 2));
            // Connected, and unpaired since.
            devices.insert("gone-phone".into(), (OWNER.into(), unpaired_tx.into(), 3));
            devices.insert(second.id.clone(), (OWNER.into(), second_tx.into(), 4));
        }
        let _plugin = reported(&hub, &rx);
        assert!(matches!(next(&second_rx), ToDevice::HeldTask { .. }));
        assert!(guest_rx.recv_timeout(Duration::from_millis(200)).is_err());
        assert!(unpaired_rx.try_recv().is_err());
    }

    #[test]
    fn the_persons_other_devices_get_the_resumed_card_too() {
        let (_dir, hub, store, phone, rx) = fixture();
        let second = device("tablet", OWNER);
        store.add_device(&second).unwrap();
        let (second_tx, second_rx) = channel();
        let (mut plugin, from_bridge) = reported(&hub, &rx);
        hub.devices
            .lock()
            .unwrap()
            .insert(second.id.clone(), (OWNER.into(), second_tx.into(), 2));
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        let sent = plugin_frame(&from_bridge).id;
        say(
            &mut plugin,
            "resumed",
            FromPlugin::HeldTaskResumed { of: sent },
        );
        let resumed = card(next(&second_rx));
        assert_eq!(resumed.state, HeldTaskState::Resumed);
        // The receipt is the asking device's alone.
        assert!(matches!(next(&second_rx), ToDevice::Message(_)));
        assert!(second_rx.recv_timeout(Duration::from_millis(200)).is_err());
    }

    #[test]
    fn a_card_no_longer_held_cannot_be_resumed() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (mut plugin, from_bridge) = reported(&hub, &rx);
        say(
            &mut plugin,
            "report-2",
            FromPlugin::HeldTasks { tasks: vec![] },
        );
        plugin_frame(&from_bridge);
        let released = card(next(&rx));
        assert_eq!(released.state, HeldTaskState::Released);
        let error = hub
            .held_task_resume(
                &store,
                &phone,
                OWNER,
                MessageId::new("tap").unwrap(),
                resume("t1", released.revision),
            )
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
    }

    #[test]
    fn the_same_request_while_pending_and_after_unconfirmed_reaches_the_runtime_once() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge) = reported(&hub, &rx);
        let tap = MessageId::new("tap").unwrap();
        hub.held_task_resume(&store, &phone, OWNER, tap.clone(), resume("t1", 0))
            .unwrap();
        hub.held_task_resume(&store, &phone, OWNER, tap.clone(), resume("t1", 0))
            .unwrap();
        plugin_frame(&from_bridge);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
        for pending in hub.held_tasks.lock().unwrap().pending.values_mut() {
            pending.started -= TIMEOUT;
        }
        hub.expire_held_resumes(&store);
        let first = next(&rx);
        assert!(matches!(&first, ToDevice::Error(e) if e.code == ErrorCode::Unconfirmed));
        // Sent again by the device: the same answer, nothing to the runtime.
        hub.held_task_resume(&store, &phone, OWNER, tap, resume("t1", 0))
            .unwrap();
        assert_eq!(next(&rx), first);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
    }

    #[test]
    fn a_confirmation_after_the_timeout_is_still_recorded() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (mut plugin, from_bridge) = reported(&hub, &rx);
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        let sent = plugin_frame(&from_bridge).id;
        for pending in hub.held_tasks.lock().unwrap().pending.values_mut() {
            pending.started -= TIMEOUT;
        }
        hub.expire_held_resumes(&store);
        assert!(matches!(next(&rx), ToDevice::Error(e) if e.code == ErrorCode::Unconfirmed));
        say(
            &mut plugin,
            "late",
            FromPlugin::HeldTaskResumed { of: sent },
        );
        assert_eq!(card(next(&rx)).state, HeldTaskState::Resumed);
        assert_eq!(
            resume_lines(&store),
            [
                "lab/main t1 requested",
                "lab/main t1 unknown: timed out",
                "lab/main t1 confirmed late"
            ]
        );
    }

    #[test]
    fn an_answer_is_not_dropped_when_the_paired_devices_cannot_be_read() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (mut plugin, from_bridge) = reported(&hub, &rx);
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        let sent = plugin_frame(&from_bridge).id;
        break_table(&hub, "devices");
        say(
            &mut plugin,
            "refused",
            FromPlugin::Error(ErrorBody {
                of: Some(sent),
                code: ErrorCode::Conflict,
                message: "no longer blocked".into(),
            }),
        );
        let ToDevice::Error(error) = next(&rx) else {
            panic!("an answer");
        };
        assert_eq!(
            (error.of.unwrap().as_str(), error.code),
            ("tap", ErrorCode::Unconfirmed)
        );
    }

    #[test]
    fn a_resume_the_log_cannot_record_is_not_sent() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge) = reported(&hub, &rx);
        break_table(&hub, "log");
        let error = hub
            .held_task_resume(
                &store,
                &phone,
                OWNER,
                MessageId::new("tap").unwrap(),
                resume("t1", 0),
            )
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Internal);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
        assert!(hub.held_tasks.lock().unwrap().pending.is_empty());
    }

    #[test]
    fn a_confirmed_resume_the_bridge_cannot_record_is_unconfirmed_and_recorded_later() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (mut plugin, from_bridge) = reported(&hub, &rx);
        let before = store.held_task(AGENT, "t1").unwrap().unwrap().info.revision;
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        let sent = plugin_frame(&from_bridge).id;
        block_writes(&hub);
        say(
            &mut plugin,
            "resumed",
            FromPlugin::HeldTaskResumed { of: sent },
        );
        // No card the store never gave: one read as resumed would carry a
        // revision the recorded card reuses.
        assert_eq!(next(&rx), notice("tap"));
        assert_eq!(state(&store, "t1"), HeldTaskState::Held, "not written yet");
        assert!(
            hub.held_sync_order
                .lock()
                .unwrap()
                .has_pending_store_writes(),
            "owed under the ordering lock, for a sync's cut"
        );
        unblock_writes(&hub);
        // The plugin's next report, without the task, does not release it:
        // the resume is recorded first.
        say(
            &mut plugin,
            "report-2",
            FromPlugin::HeldTasks { tasks: vec![] },
        );
        plugin_frame(&from_bridge);
        assert_eq!(state(&store, "t1"), HeldTaskState::Resumed);
        assert!(hub.held_sync_order.lock().unwrap().unrecorded.is_empty());
        // The card the devices get is the one stored, at its own revision.
        let recorded = card(next(&rx));
        assert_eq!(recorded.state, HeldTaskState::Resumed);
        assert_eq!(recorded.revision, before + 1);
    }

    #[test]
    fn cards_that_could_not_expire_expire_at_the_next_sweep() {
        let (_dir, hub, store, _phone, rx) = fixture();
        store
            .report_held_tasks(AGENT, &home_id(AGENT), &[task("t1")])
            .unwrap();
        block_writes(&hub);
        let _plugin = fake_plugin(&hub, vec![Capability::Typing]);
        assert_eq!(state(&store, "t1"), HeldTaskState::Held);
        unblock_writes(&hub);
        hub.expire_held_resumes(&store);
        assert_eq!(card(next(&rx)).state, HeldTaskState::Expired);
        assert!(hub.held_sync_order.lock().unwrap().expiring.is_empty());
    }

    #[test]
    fn a_channel_without_held_tasks_answers_a_resume_unsupported() {
        let (_dir, hub, store, phone, rx) = fixture();
        store
            .report_held_tasks(AGENT, &home_id(AGENT), &[task("t1")])
            .unwrap();
        // Expiry fails, so the card is still held when the person taps.
        block_writes(&hub);
        let (_plugin, from_bridge) = fake_plugin(&hub, vec![Capability::Typing]);
        unblock_writes(&hub);
        let error = hub
            .held_task_resume(
                &store,
                &phone,
                OWNER,
                MessageId::new("tap").unwrap(),
                resume("t1", 0),
            )
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
        drop(rx);
    }

    #[test]
    fn a_forgotten_agents_report_is_refused() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (mut plugin, from_bridge) = reported(&hub, &rx);
        store.forget_agent(AGENT, OWNER, &phone.id).unwrap();
        say(
            &mut plugin,
            "report-2",
            FromPlugin::HeldTasks {
                tasks: vec![task("t1")],
            },
        );
        let FromBridge::Error(error) = plugin_frame(&from_bridge).body else {
            panic!("refused");
        };
        assert_eq!(error.code, ErrorCode::NotAllowed);
        assert!(store.held_task(AGENT, "t1").unwrap().is_none());
    }

    // A resume's answer once the host's person, the card's owner or the
    // asking device's pairing changed: only the fixed notice, or nothing.

    const NEW_OWNER: &str = "new-owner@example.com";
    const MARKER: &str = "SYNTHETIC-B-ONLY-MARKER";

    /// The one answer a device that may no longer read the card is sent.
    fn notice(of: &str) -> ToDevice {
        ToDevice::Error(ErrorBody {
            of: Some(MessageId::new(of).unwrap()),
            code: ErrorCode::Unconfirmed,
            message: UNCONFIRMED.into(),
        })
    }

    /// Every frame `rx` gets, until none comes for `ms`.
    fn drain(rx: &Receiver<ToDevice>, ms: u64) -> Vec<ToDevice> {
        std::iter::from_fn(|| rx.recv_timeout(Duration::from_millis(ms)).ok()).collect()
    }

    /// The phone's resume `tap` of t1, sent to the runtime: the plugin, the
    /// frames it was sent, its connection and the plugin request's id.
    fn sent_resume(
        hub: &Arc<Hub>,
        store: &Store,
        phone: &Device,
        rx: &Receiver<ToDevice>,
    ) -> (
        UnixStream,
        Receiver<Envelope<FromBridge>>,
        String,
        MessageId,
    ) {
        let (plugin, from_bridge) = reported(hub, rx);
        hub.held_task_resume(
            store,
            phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        let sent = plugin_frame(&from_bridge).id;
        let connection = hub.held_tasks.lock().unwrap().connections[AGENT].clone();
        (plugin, from_bridge, connection, sent)
    }

    /// A paired and connected device of the next host's person.
    fn new_owners_device(hub: &Hub, store: &Store) -> Receiver<ToDevice> {
        store.add_device(&device("b-phone", NEW_OWNER)).unwrap();
        let (tx, rx) = channel();
        hub.devices
            .lock()
            .unwrap()
            .insert("b-phone".into(), (NEW_OWNER.into(), tx.into(), 9));
        rx
    }

    /// The host's person becomes NEW_OWNER, then the runtime reports t1
    /// again with text that is theirs alone to read.
    fn transfer_with_new_text(hub: &Hub, store: &Store) {
        store.set_host(NEW_OWNER).unwrap();
        hub.held_tasks_report(
            store,
            AGENT,
            vec![HeldTask {
                title: format!("{MARKER} title"),
                reason: MARKER.into(),
                revision: HeldTaskRevision::new("e:99").unwrap(),
                ..task("t1")
            }],
        )
        .unwrap();
        assert_eq!(
            store.held_task(AGENT, "t1").unwrap().unwrap().owner,
            NEW_OWNER
        );
    }

    /// Whether any of `frames` carries the next owner's text.
    fn carries_marker(frames: &[ToDevice]) -> bool {
        frames.iter().any(|f| format!("{f:?}").contains(MARKER))
    }

    /// Unchanged host, owner and pairing: the result reaches the asking
    /// device, is kept, and a replay gets it again without the runtime.
    #[test]
    fn an_unchanged_owner_and_pairing_get_the_result_and_its_replay() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        let frames = drain(&rx, 300);
        let result = frames.last().unwrap().clone();
        assert!(matches!(
            &result,
            ToDevice::HeldTaskResult { of, held_task }
                if of.as_str() == "tap" && held_task.state == HeldTaskState::Resumed
                    && held_task.title == "Task t1"
        ));
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        assert_eq!(drain(&rx, 300), [result]);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
        assert_eq!(
            resume_lines(&store),
            ["lab/main t1 requested", "lab/main t1 confirmed"]
        );
    }

    /// The host's person changed, then the runtime confirmed: the former
    /// one's device gets the fixed notice alone, never the new owner's card.
    #[test]
    fn a_result_after_the_hosts_person_changed_is_only_the_fixed_notice() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        let b = new_owners_device(&hub, &store);
        transfer_with_new_text(&hub, &store);
        assert!(carries_marker(&drain(&b, 100)), "the new owner's card");
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
        assert_eq!(
            resume_lines(&store),
            ["lab/main t1 requested", "lab/main t1 confirmed"]
        );
    }

    /// The answer kept for a replay of plugin request `sent`.
    fn kept(hub: &Hub, sent: &MessageId) -> ToDevice {
        hub.held_tasks
            .lock()
            .unwrap()
            .completed
            .iter()
            .find(|(key, _, _)| key == sent.as_str())
            .map(|(_, _, answer)| answer.clone())
            .expect("a kept answer")
    }

    /// Held again since, by the new owner's runtime revision (`Ok(None)`):
    /// the answer kept for a replay holds no card of theirs.
    #[test]
    fn the_answer_kept_after_the_hosts_person_changed_holds_no_card_of_theirs() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, _from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        transfer_with_new_text(&hub, &store);
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert_eq!(kept(&hub, &sent), notice("tap"));
    }

    /// Released since with the new owner's text, then confirmed
    /// (`Ok(Some)`): the card is resumed and sent to the new owner's
    /// devices; the former one's device gets, and keeps, only the notice.
    #[test]
    fn a_released_card_resumed_after_the_hosts_person_changed_goes_to_the_new_owner_alone() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        let b = new_owners_device(&hub, &store);
        transfer_with_new_text(&hub, &store);
        hub.held_tasks_report(&store, AGENT, vec![]).unwrap();
        assert_eq!(state(&store, "t1"), HeldTaskState::Released);
        drain(&b, 100);
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert_eq!(kept(&hub, &sent), notice("tap"));
        let theirs = drain(&b, 300);
        assert!(theirs.iter().any(|f| matches!(
            f,
            ToDevice::HeldTask { held_task }
                if held_task.state == HeldTaskState::Resumed && held_task.reason == MARKER
        )));
        assert!(
            !theirs
                .iter()
                .any(|f| matches!(f, ToDevice::HeldTaskResult { .. } | ToDevice::Error(_))),
            "the receipt is the asking device's alone"
        );
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
        assert_eq!(
            resume_lines(&store),
            ["lab/main t1 requested", "lab/main t1 confirmed"]
        );
    }

    /// The host's person changed at the same runtime revision, and the
    /// confirmation cannot be written: the former one's device gets, and
    /// keeps, only the notice; the resume is recorded later, for the new
    /// owner's devices.
    #[test]
    fn a_resume_that_cannot_be_recorded_after_the_hosts_person_changed_is_only_the_notice() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        let b = new_owners_device(&hub, &store);
        store.set_host(NEW_OWNER).unwrap();
        // The new owner's text, at the runtime revision the resume was sent at.
        rusqlite::Connection::open(&hub.store_path)
            .unwrap()
            .execute(
                "UPDATE held_tasks SET body = replace(body, 'Task t1', ?1)",
                [MARKER],
            )
            .unwrap();
        assert_eq!(
            store.held_task(AGENT, "t1").unwrap().unwrap().info.title,
            MARKER
        );
        block_writes(&hub);
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert_eq!(kept(&hub, &sent), notice("tap"));
        assert_eq!(state(&store, "t1"), HeldTaskState::Held, "not written yet");
        assert_eq!(hub.held_sync_order.lock().unwrap().unrecorded.len(), 1);
        unblock_writes(&hub);
        hub.expire_held_resumes(&store);
        assert_eq!(state(&store, "t1"), HeldTaskState::Resumed);
        assert!(drain(&b, 300).iter().any(|f| matches!(
            f,
            ToDevice::HeldTask { held_task }
                if held_task.state == HeldTaskState::Resumed && held_task.title == MARKER
        )));
        assert!(drain(&rx, 200).is_empty());
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
        assert_eq!(
            resume_lines(&store),
            ["lab/main t1 requested", "lab/main t1 confirmed"]
        );
    }

    /// The runtime's refusal, written after the host's person changed:
    /// its text reaches neither the former one's device nor its replay.
    #[test]
    fn a_runtime_error_after_the_hosts_person_changed_is_only_the_notice() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        store.set_host(NEW_OWNER).unwrap();
        assert!(hub.held_task_error(
            &store,
            AGENT,
            &connection,
            &ErrorBody {
                of: Some(sent.clone()),
                code: ErrorCode::Conflict,
                message: format!("{MARKER}: written after the change"),
            },
        ));
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert_eq!(kept(&hub, &sent), notice("tap"));
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
        assert_eq!(
            resume_lines(&store),
            ["lab/main t1 requested", "lab/main t1 answered conflict"]
        );
    }

    /// The card is no longer the asking person's, though they are still the
    /// host's: the runtime's refusal of the resume reaches their device only
    /// as the notice.
    #[test]
    fn a_runtime_error_for_a_card_now_anothers_is_only_the_notice() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, _from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        rusqlite::Connection::open(&hub.store_path)
            .unwrap()
            .execute(
                "UPDATE conversations SET owner = ?1 WHERE id = ?2",
                [NEW_OWNER, home_id(AGENT).as_str()],
            )
            .unwrap();
        assert_eq!(store.host_person().unwrap().as_deref(), Some(OWNER));
        assert_eq!(
            store.held_task(AGENT, "t1").unwrap().unwrap().owner,
            NEW_OWNER
        );
        assert!(hub.held_task_error(
            &store,
            AGENT,
            &connection,
            &ErrorBody {
                of: Some(sent.clone()),
                code: ErrorCode::Internal,
                message: format!("{MARKER}: the runtime failed"),
            },
        ));
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert_eq!(kept(&hub, &sent), notice("tap"));
    }

    /// While its resume is pending, the host's person changes to NEW_OWNER,
    /// whose text the card now holds, and the asking device's pairing is
    /// replaced, under the same id and person, by one `rekey` changes. The
    /// change of host alone would earn the notice; the old keys earn
    /// nothing for the pending answer: no frame at all is sent, and the
    /// card is NEW_OWNER's so no ordinary publication reaches the device
    /// either. A synthetic replay with the old keys also gets nothing,
    /// while a replay from the live re-keyed row gets only the notice
    /// (because the host moved to NEW_OWNER), never NEW_OWNER's text, and
    /// the runtime is not asked again.
    fn a_rekeyed_pairing_is_sent_no_answer(rekey: fn(&mut Device)) {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        // Whatever the device was sent while the card was its person's.
        drain(&rx, 100);
        transfer_with_new_text(&hub, &store);
        let mut again = phone.clone();
        rekey(&mut again);
        assert!(store.remove_device(&phone.id).unwrap());
        store.add_device(&again).unwrap();
        let paired = store.device(&phone.id).unwrap().unwrap();
        assert_eq!(paired.person, OWNER);
        assert!(paired.noise_key != phone.noise_key || paired.device_key != phone.device_key);
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        assert_eq!(drain(&rx, 300), []);
        assert_eq!(kept(&hub, &sent), notice("tap"));
        // Replay carrying the pairing's old keys: exercises `vetted`'s key
        // comparison on the replay leg, but cannot occur in production because
        // the `Device` passed to `held_task_resume` always comes from the live row.
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        assert_eq!(drain(&rx, 300), []);
        // Replay by the re-keyed live row. In this fixture the host has moved
        // to NEW_OWNER, so the device gets the notice for that reason alone,
        // whatever the replay leg does with keys: this assertion cannot tell a
        // replay that compares keys from one that does not. It only shows that
        // a re-keyed device is never sent the new owner's text.
        hub.held_task_resume(
            &store,
            &again,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        let replayed = drain(&rx, 300);
        assert_eq!(replayed, [notice("tap")]);
        assert!(!carries_marker(&replayed));
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
        assert_eq!(
            resume_lines(&store),
            ["lab/main t1 requested", "lab/main t1 confirmed"]
        );
    }

    #[test]
    fn a_pairing_whose_noise_key_changed_is_sent_no_answer() {
        a_rekeyed_pairing_is_sent_no_answer(|d| d.noise_key = vec![77; 32]);
    }

    #[test]
    fn a_pairing_whose_device_key_changed_is_sent_no_answer() {
        a_rekeyed_pairing_is_sent_no_answer(|d| d.device_key = vec![88; 32]);
    }

    /// With the host and card unchanged, the kept answer is the full result.
    /// After re-keying the pairing under the same id and person, a stale
    /// `Device` carrying the old keys is sent nothing (pinning `vetted`'s key
    /// check on the replay leg), while the live re-keyed row gets the kept
    /// full answer again. That second half pins what `docs/protocol.md` says
    /// of a kept answer: it goes to the asking device while it is still paired
    /// to its person, and the replay leg takes the pairing from the live row,
    /// not from the keys the device asked with (only an answer still waiting
    /// is held to those). Making the replay leg stricter would change the
    /// sentence and this test together. Device ids cannot survive a re-key in
    /// production, so neither half is reachable there today.
    #[test]
    fn a_replay_vouches_for_the_live_pairing_and_a_stale_one_is_sent_nothing() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        let results: Vec<_> = drain(&rx, 300)
            .into_iter()
            .filter(|f| matches!(f, ToDevice::HeldTaskResult { .. }))
            .collect();
        assert_eq!(results.len(), 1);
        let result = results.into_iter().next().unwrap();
        assert_ne!(result, notice("tap"));
        assert_eq!(kept(&hub, &sent), result);

        let mut again = phone.clone();
        again.noise_key = vec![77; 32];
        assert!(store.remove_device(&phone.id).unwrap());
        store.add_device(&again).unwrap();
        let paired = store.device(&phone.id).unwrap().unwrap();
        assert_eq!(paired.person, OWNER);
        assert_eq!(paired.noise_key, again.noise_key);
        assert_eq!(paired.device_key, again.device_key);
        assert_ne!(paired.noise_key, phone.noise_key);

        // Stale `Device` with the old keys: fails if `vetted` stops comparing
        // keys on the replay leg.
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        assert_eq!(drain(&rx, 300), []);

        // Live re-keyed row: the replay leg takes its pairing from this row,
        // so it is sent the kept answer. Fails if the replay leg is made to
        // hold a device to the keys it asked with.
        hub.held_task_resume(
            &store,
            &again,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        assert_eq!(drain(&rx, 300), [result]);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
        assert_eq!(
            resume_lines(&store),
            ["lab/main t1 requested", "lab/main t1 confirmed"]
        );
    }

    /// Whether any of `frames` answers a resume.
    fn answers(frames: &[ToDevice]) -> bool {
        frames
            .iter()
            .any(|f| matches!(f, ToDevice::HeldTaskResult { .. } | ToDevice::Error(_)))
    }

    /// `table` cannot be read once the resume was sent: whether the runtime
    /// confirmed (`refused` false) or refused it, the asking device is sent
    /// the notice alone, and it is what a replay gets.
    fn an_unreadable_table_answers_only_the_notice(table: &str, refused: bool) {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, _from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        break_table(&hub, table);
        if refused {
            assert!(hub.held_task_error(
                &store,
                AGENT,
                &connection,
                &ErrorBody {
                    of: Some(sent.clone()),
                    code: ErrorCode::Conflict,
                    message: format!("{MARKER}: the runtime refused"),
                },
            ));
        } else {
            hub.held_task_resumed(&store, AGENT, &connection, &sent);
        }
        let frames = drain(&rx, 300);
        assert_eq!(
            frames
                .iter()
                .filter(|f| answers(std::slice::from_ref(f)))
                .collect::<Vec<_>>(),
            [&notice("tap")],
            "{table}: {frames:?}"
        );
        assert_eq!(kept(&hub, &sent), notice("tap"), "{table}");
    }

    #[test]
    fn a_result_when_the_paired_devices_cannot_be_read_is_only_the_notice() {
        an_unreadable_table_answers_only_the_notice("devices", false);
    }

    #[test]
    fn a_runtime_error_when_the_paired_devices_cannot_be_read_is_only_the_notice() {
        an_unreadable_table_answers_only_the_notice("devices", true);
    }

    #[test]
    fn a_result_when_the_hosts_person_cannot_be_read_is_only_the_notice() {
        an_unreadable_table_answers_only_the_notice("settings", false);
    }

    #[test]
    fn a_runtime_error_when_the_hosts_person_cannot_be_read_is_only_the_notice() {
        an_unreadable_table_answers_only_the_notice("settings", true);
    }

    #[test]
    fn a_result_when_the_card_cannot_be_read_is_only_the_notice() {
        an_unreadable_table_answers_only_the_notice("held_tasks", false);
    }

    #[test]
    fn a_runtime_error_when_the_card_cannot_be_read_is_only_the_notice() {
        an_unreadable_table_answers_only_the_notice("held_tasks", true);
    }

    /// Answered while the asking person was the host's, then the host's
    /// person changed: the same request again gets only the notice, and the
    /// runtime is not asked again.
    #[test]
    fn a_replay_after_the_hosts_person_changed_is_only_the_notice() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        assert!(matches!(
            drain(&rx, 300).last(),
            Some(ToDevice::HeldTaskResult { .. })
        ));
        transfer_with_new_text(&hub, &store);
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
        assert_eq!(
            resume_lines(&store),
            ["lab/main t1 requested", "lab/main t1 confirmed"]
        );
    }

    /// No answer in time, the host's person changed: the former one's
    /// device gets only the notice; the confirmation that comes late
    /// resumes the card for the new owner's devices and sends the former
    /// one's nothing; nothing reaches the runtime again.
    #[test]
    fn a_timeout_and_a_late_confirmation_after_the_hosts_person_changed() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        let b = new_owners_device(&hub, &store);
        store.set_host(NEW_OWNER).unwrap();
        for pending in hub.held_tasks.lock().unwrap().pending.values_mut() {
            pending.started -= TIMEOUT;
        }
        hub.expire_held_resumes(&store);
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert_eq!(kept(&hub, &sent), notice("tap"));
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        assert_eq!(state(&store, "t1"), HeldTaskState::Resumed);
        assert!(drain(&b, 300).iter().any(|f| matches!(
            f,
            ToDevice::HeldTask { held_task } if held_task.state == HeldTaskState::Resumed
        )));
        assert!(drain(&rx, 200).is_empty());
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
        assert_eq!(
            resume_lines(&store),
            [
                "lab/main t1 requested",
                "lab/main t1 unknown: timed out",
                "lab/main t1 confirmed late"
            ]
        );
    }

    /// The agent's channel closed after the host's person changed: the
    /// former one's device gets only the notice.
    #[test]
    fn a_plugin_disconnect_after_the_hosts_person_changed_is_only_the_notice() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, _from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        transfer_with_new_text(&hub, &store);
        hub.held_task_disconnected(&store, AGENT, &connection);
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert_eq!(kept(&hub, &sent), notice("tap"));
        assert_eq!(
            resume_lines(&store),
            ["lab/main t1 requested", "lab/main t1 unknown: disconnected"]
        );
    }

    /// The asking device was not connected when the answer came, after the
    /// host's person changed: nothing is sent when it connects again, and
    /// the same request then gets only the notice, without the runtime.
    #[test]
    fn a_device_away_when_its_answer_came_gets_only_the_notice_when_it_asks_again() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        transfer_with_new_text(&hub, &store);
        hub.devices.lock().unwrap().remove(&phone.id);
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        assert!(drain(&rx, 200).is_empty());
        let (tx, back) = channel();
        hub.devices
            .lock()
            .unwrap()
            .insert(phone.id.clone(), (OWNER.into(), tx.into(), 2));
        assert!(drain(&back, 300).is_empty(), "nothing on its own");
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        assert_eq!(drain(&back, 300), [notice("tap")]);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
    }

    /// Writes `settings.host_person` directly without touching
    /// `conversations.owner`, isolating the host-person check in `vetted`.
    fn set_host_person_only(hub: &Hub, person: &str) {
        rusqlite::Connection::open(&hub.store_path)
            .unwrap()
            .execute(
                "UPDATE settings SET value = ?1 WHERE name = 'host_person'",
                [person],
            )
            .unwrap();
    }

    /// Writes `conversations.owner` directly without touching
    /// `settings.host_person`, isolating the card-owner check in `vetted`.
    fn set_conversation_owner_only(hub: &Hub, owner: &str) {
        rusqlite::Connection::open(&hub.store_path)
            .unwrap()
            .execute(
                "UPDATE conversations SET owner = ?1 WHERE id = ?2",
                [owner, home_id(AGENT).as_str()],
            )
            .unwrap();
    }

    /// Only `settings.host_person` changed while the card's conversation owner
    /// remained the asking person: the confirmed result is replaced with the
    /// fixed notice, kept as the notice, and replayed as the notice.
    #[test]
    fn a_result_when_only_the_hosts_person_changed_is_only_the_notice() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        set_host_person_only(&hub, NEW_OWNER);
        assert_eq!(store.host_person().unwrap().as_deref(), Some(NEW_OWNER));
        assert_eq!(store.held_task(AGENT, "t1").unwrap().unwrap().owner, OWNER);
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        let frames = drain(&rx, 300);
        assert_eq!(
            frames
                .iter()
                .filter(|f| answers(std::slice::from_ref(f)))
                .collect::<Vec<_>>(),
            [&notice("tap")],
            "unexpected resume answer: {frames:?}"
        );
        assert_eq!(kept(&hub, &sent), notice("tap"));
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
    }

    /// Only `settings.host_person` changed while the card's conversation owner
    /// remained the asking person: a runtime error is replaced with the fixed
    /// notice, kept as the notice, and replayed as the notice.
    #[test]
    fn a_runtime_error_when_only_the_hosts_person_changed_is_only_the_notice() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        set_host_person_only(&hub, NEW_OWNER);
        assert_eq!(store.host_person().unwrap().as_deref(), Some(NEW_OWNER));
        assert_eq!(store.held_task(AGENT, "t1").unwrap().unwrap().owner, OWNER);
        assert!(hub.held_task_error(
            &store,
            AGENT,
            &connection,
            &ErrorBody {
                of: Some(sent.clone()),
                code: ErrorCode::Internal,
                message: format!("{MARKER}: the runtime failed"),
            },
        ));
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert_eq!(kept(&hub, &sent), notice("tap"));
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
    }

    /// Answered while both host and card owner were the asking person, then
    /// only `settings.host_person` changed while `conversations.owner` stayed
    /// the original owner: replaying the request replaces the kept result with
    /// the fixed notice.
    #[test]
    fn a_replay_when_only_the_hosts_person_changed_is_only_the_notice() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        assert!(matches!(
            drain(&rx, 300).last(),
            Some(ToDevice::HeldTaskResult { .. })
        ));
        set_host_person_only(&hub, NEW_OWNER);
        assert_eq!(store.host_person().unwrap().as_deref(), Some(NEW_OWNER));
        assert_eq!(store.held_task(AGENT, "t1").unwrap().unwrap().owner, OWNER);
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
    }

    /// Converse of `a_replay_when_only_the_hosts_person_changed_is_only_the_notice`:
    /// answered while both host and card owner were the asking person, then
    /// only `conversations.owner` changed while `settings.host_person` stayed
    /// the original owner: replaying the request replaces the kept result with
    /// the fixed notice.
    #[test]
    fn a_replay_when_only_the_card_owner_changed_is_only_the_notice() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        assert!(matches!(
            drain(&rx, 300).last(),
            Some(ToDevice::HeldTaskResult { .. })
        ));
        set_conversation_owner_only(&hub, NEW_OWNER);
        assert_eq!(store.host_person().unwrap().as_deref(), Some(OWNER));
        assert_eq!(
            store.held_task(AGENT, "t1").unwrap().unwrap().owner,
            NEW_OWNER
        );
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
    }

    /// A resume passes the pre-open replay check and pauses before opening the
    /// channel; meanwhile the same request id is sent and confirmed while the
    /// original owner still holds the host, then the host's person changes.
    /// When the first call resumes and hits the post-open replay check, it
    /// delivers only the fixed notice, never the kept result or new text.
    #[test]
    fn a_post_open_replay_after_the_hosts_person_changed_is_only_the_notice() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge) = reported(&hub, &rx);
        let connection = hub.held_tasks.lock().unwrap().connections[AGENT].clone();
        let checkpoint = Arc::new((std::sync::Barrier::new(2), std::sync::Barrier::new(2)));
        hub.held_tasks.lock().unwrap().before_open = Some(Arc::clone(&checkpoint));
        let worker_hub = Arc::clone(&hub);
        let worker_phone = phone.clone();
        let worker = std::thread::spawn(move || {
            let store = worker_hub.store().unwrap();
            worker_hub.held_task_resume(
                &store,
                &worker_phone,
                OWNER,
                MessageId::new("tap").unwrap(),
                resume("t1", 0),
            )
        });
        checkpoint.0.wait();
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        let sent = plugin_frame(&from_bridge).id;
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        assert!(matches!(
            drain(&rx, 300).last(),
            Some(ToDevice::HeldTaskResult { .. })
        ));
        assert!(matches!(kept(&hub, &sent), ToDevice::HeldTaskResult { .. }));
        transfer_with_new_text(&hub, &store);
        checkpoint.1.wait();
        worker.join().unwrap().unwrap();
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
        assert_eq!(
            resume_lines(&store),
            ["lab/main t1 requested", "lab/main t1 confirmed"]
        );
    }

    /// Registers a `HeldTasks`-capable plugin whose peer socket is already
    /// closed, with no reader thread to race `held_task_disconnected` against
    /// `held_task_resume`'s own send-failure cleanup.
    fn broken_plugin(hub: &Arc<Hub>, store: &Store, rx: &Receiver<ToDevice>) {
        let endpoint = &hub.agents()[0];
        let listener = UnixListener::bind(&endpoint.socket).unwrap();
        let peer = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = Vec::new();
            reader.read_until(b'\n', &mut line).unwrap();
            writer
                .write_all(&encode_line(&Envelope::new(
                    MessageId::new("hello").unwrap(),
                    FromPlugin::Hello {
                        runtime: "hermes".into(),
                        agent: "main".into(),
                        capabilities: vec![Capability::HeldTasks],
                    },
                )))
                .unwrap();
        });
        let (_, _reader, writer) =
            plugin::connect(&endpoint.socket, &endpoint.token, &home_id(AGENT)).unwrap();
        peer.join().unwrap();
        let closer = writer.closer().unwrap();
        hub.plugins.lock().unwrap().insert(
            AGENT.into(),
            Plugin {
                capabilities: vec![Capability::HeldTasks],
                generation: 1,
                endpoint: None,
                out: Arc::new(Mutex::new(PluginOut::new(writer, &[]))),
                closer,
            },
        );
        hub.held_task_connected(Some(store), AGENT, "broken-conn", &[Capability::HeldTasks]);
        hub.held_tasks_report(store, AGENT, vec![task("t1")])
            .unwrap();
        assert_eq!(card(next(rx)).task.as_str(), "t1");
        assert!(matches!(next(rx), ToDevice::Message(_)));
    }

    /// Writing the resume frame to the plugin fails, and the host's person
    /// changes before `finish` vets the send-failure answer: the I/O error
    /// text is replaced by the fixed notice, kept as the notice, and replayed
    /// as the notice.
    #[test]
    fn a_send_failure_after_the_hosts_person_changed_is_only_the_notice() {
        let (_dir, hub, store, phone, rx) = fixture();
        broken_plugin(&hub, &store, &rx);
        let checkpoint = Arc::new((std::sync::Barrier::new(2), std::sync::Barrier::new(2)));
        hub.held_tasks.lock().unwrap().before_send_failure_finish = Some(Arc::clone(&checkpoint));
        let worker_hub = Arc::clone(&hub);
        let worker_phone = phone.clone();
        let worker = std::thread::spawn(move || {
            let store = worker_hub.store().unwrap();
            worker_hub.held_task_resume(
                &store,
                &worker_phone,
                OWNER,
                MessageId::new("tap").unwrap(),
                resume("t1", 0),
            )
        });
        checkpoint.0.wait();
        transfer_with_new_text(&hub, &store);
        checkpoint.1.wait();
        worker.join().unwrap().unwrap();
        let rpc = rpc_id(&phone.id, OWNER, &MessageId::new("tap").unwrap());
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert_eq!(kept(&hub, &rpc), notice("tap"));
        assert_eq!(
            resume_lines(&store),
            ["lab/main t1 requested", "lab/main t1 unknown: not sent"]
        );
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        assert_eq!(drain(&rx, 300), [notice("tap")]);
    }

    /// Writing the resume frame to the plugin fails while authority is still
    /// valid, so the original `Unconfirmed` send-failure error is delivered
    /// and cached. Once the host's person changes, replaying the same request
    /// id must vet the cached error down to the fixed notice alone, with no
    /// extra send.
    #[test]
    fn a_replayed_send_failure_after_the_hosts_person_changed_is_only_the_notice() {
        let (_dir, hub, store, phone, rx) = fixture();
        broken_plugin(&hub, &store, &rx);
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        let rpc = rpc_id(&phone.id, OWNER, &MessageId::new("tap").unwrap());
        let first = drain(&rx, 300);
        assert_eq!(first.len(), 1);
        let original_error = &first[0];
        assert_ne!(*original_error, notice("tap"));
        assert!(matches!(
            original_error,
            ToDevice::Error(ErrorBody {
                of: Some(of),
                code: ErrorCode::Unconfirmed,
                message,
            }) if of.as_str() == "tap"
                && message.ends_with(UNCONFIRMED)
                && message != UNCONFIRMED
        ));
        assert_eq!(kept(&hub, &rpc), *original_error);
        assert_eq!(
            resume_lines(&store),
            ["lab/main t1 requested", "lab/main t1 unknown: not sent"]
        );

        transfer_with_new_text(&hub, &store);
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        assert_eq!(drain(&rx, 300), [notice("tap")]);
        assert_eq!(kept(&hub, &rpc), *original_error);
        assert_eq!(
            resume_lines(&store),
            ["lab/main t1 requested", "lab/main t1 unknown: not sent"]
        );
        assert!(hub.held_tasks.lock().unwrap().pending.is_empty());
    }

    /// Pins pre-existing `replayed` behavior when an already-used request id
    /// is replayed with a different `ResumeRequest` after the device was
    /// unpaired or rekeyed: `replayed` runs before vetting and returns a
    /// static `Conflict` carrying no card or owner content.
    fn a_replay_with_another_request_after_pairing_change_is_conflict(
        change_pairing: fn(&Store, &Device),
    ) {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        drain(&rx, 300);
        transfer_with_new_text(&hub, &store);
        change_pairing(&store, &phone);
        let err = hub
            .held_task_resume(
                &store,
                &phone,
                OWNER,
                MessageId::new("tap").unwrap(),
                resume("t2", 0),
            )
            .unwrap_err();
        assert_eq!(err.of, Some(MessageId::new("tap").unwrap()));
        assert_eq!(err.code, ErrorCode::Conflict);
        assert_eq!(err.message, "This request id names another resume.");
        assert!(drain(&rx, 200).is_empty());
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
    }

    #[test]
    fn a_replay_with_another_request_after_unpairing_is_conflict() {
        a_replay_with_another_request_after_pairing_change_is_conflict(|store, phone| {
            assert!(store.remove_device(&phone.id).unwrap());
        });
    }

    #[test]
    fn a_replay_with_another_request_after_rekeying_is_conflict() {
        a_replay_with_another_request_after_pairing_change_is_conflict(|store, phone| {
            let mut again = phone.clone();
            again.noise_key = vec![77; 32];
            assert!(store.remove_device(&phone.id).unwrap());
            store.add_device(&again).unwrap();
        });
    }

    /// Answered while the device was paired, then the device's pairing row is
    /// removed without changing the host's person or card owner: replaying the
    /// same request reaches `vetted`'s absent-device-row branch and delivers
    /// no frame on the device's live stream, and the runtime is not asked again.
    #[test]
    fn a_replay_after_unpairing_is_sent_no_answer() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        assert!(matches!(
            drain(&rx, 300).last(),
            Some(ToDevice::HeldTaskResult { .. })
        ));
        assert!(store.remove_device(&phone.id).unwrap());
        assert!(store.device(&phone.id).unwrap().is_none());
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        assert_eq!(drain(&rx, 300), []);
        assert!(
            from_bridge
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
    }

    // `held_tasks.sync.v1` cuts against the real card writers: each writer
    // holds `held_sync_order` from its store write until its frames are
    // queued, so a cut sees a write together with its frames or neither.

    use super::super::{
        HELD_SYNC_LIMITS, HeldSyncCut, HeldSyncLimits, HeldSyncPlan, plan_held_sync,
        take_held_sync_cut,
    };
    use crate::bridge::store::CompleteHeldTasksSnapshot;

    fn sync_cut(hub: &Hub, store: &Store, phone: &Device, rx: &Receiver<ToDevice>) -> HeldSyncCut {
        take_held_sync_cut(hub, store, phone, OWNER, rx)
    }

    /// The `(task, state, revision)` of a complete snapshot's cards.
    fn listed(cut: &HeldSyncCut) -> Vec<(String, HeldTaskState, u64)> {
        match &cut.snapshot {
            Ok(CompleteHeldTasksSnapshot::Complete(cards)) => cards
                .iter()
                .map(|c| {
                    (
                        c.info.task.as_str().to_owned(),
                        c.info.state,
                        c.info.revision,
                    )
                })
                .collect(),
            other => panic!("a complete snapshot, not {other:?}"),
        }
    }

    /// The `(task, state, revision)` of the `held_task` frames in `frames`.
    fn cards_in(frames: &[ToDevice]) -> Vec<(String, HeldTaskState, u64)> {
        frames
            .iter()
            .filter_map(|frame| match frame {
                ToDevice::HeldTask { held_task } => Some((
                    held_task.task.as_str().to_owned(),
                    held_task.state,
                    held_task.revision,
                )),
                _ => None,
            })
            .collect()
    }

    /// Takes a cut whose critical section starts `write` on its own thread
    /// and gives it time to reach the ordering lock; returns once the write
    /// is done. The write is after the cut, whenever it got the lock.
    fn cut_racing(
        hub: &Arc<Hub>,
        phone: &Device,
        rx: &Receiver<ToDevice>,
        write: impl FnOnce(Arc<Hub>) + Send + 'static,
    ) -> HeldSyncCut {
        let started = Arc::new(Mutex::new(None));
        let handle = Arc::clone(&started);
        let writer = Arc::clone(hub);
        hub.held_sync_order.lock().unwrap().at_cut = Some(Box::new(move || {
            *handle.lock().unwrap() = Some(std::thread::spawn(move || write(writer)));
            std::thread::sleep(Duration::from_millis(100));
        }));
        let store = hub.store().unwrap();
        let cut = sync_cut(hub, &store, phone, rx);
        started
            .lock()
            .unwrap()
            .take()
            .expect("the write started at the cut")
            .join()
            .unwrap();
        cut
    }

    /// A card written whose frames are not queued yet holds the cut back:
    /// the cut then has the write and its frames, never the write alone.
    #[test]
    fn held_tasks_sync_v1_cut_waits_for_a_writer_between_its_write_and_its_frames() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, _from_bridge) = reported(&hub, &rx);
        let revision = store.held_task(AGENT, "t1").unwrap().unwrap().info.revision;
        let (inside, in_section) = channel();
        let (release, released) = channel::<()>();
        hub.held_sync_order.lock().unwrap().before_enqueue = Some(Box::new(move || {
            inside.send(()).unwrap();
            released.recv().unwrap();
        }));
        let writer = {
            let hub = Arc::clone(&hub);
            std::thread::spawn(move || {
                let store = hub.store().unwrap();
                hub.held_tasks_report(&store, AGENT, vec![]).unwrap();
            })
        };
        in_section
            .recv_timeout(Duration::from_secs(5))
            .expect("the writer in its critical section");
        assert_eq!(
            state(&store, "t1"),
            HeldTaskState::Released,
            "written, its frames not queued yet"
        );
        let cutting = {
            let hub = Arc::clone(&hub);
            let phone = phone.clone();
            std::thread::spawn(move || {
                let store = hub.store().unwrap();
                let cut = sync_cut(&hub, &store, &phone, &rx);
                (cut, rx)
            })
        };
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            !cutting.is_finished(),
            "the cut waits for the writer's frames"
        );
        release.send(()).unwrap();
        writer.join().unwrap();
        let (cut, rx) = cutting.join().unwrap();
        assert!(listed(&cut).is_empty(), "the release is in the snapshot");
        assert_eq!(
            cards_in(&cut.pre_cut),
            [("t1".to_owned(), HeldTaskState::Released, revision + 1)],
            "and its frame is before the cut"
        );
        assert!(
            cards_in(&rx.try_iter().collect::<Vec<_>>()).is_empty(),
            "nothing of the write is left for after the cut"
        );
    }

    #[test]
    fn held_tasks_sync_v1_a_report_racing_the_cut_is_queued_after_it() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, _from_bridge) = reported(&hub, &rx);
        let cut = cut_racing(&hub, &phone, &rx, |hub| {
            let store = hub.store().unwrap();
            hub.held_tasks_report(&store, AGENT, vec![]).unwrap();
        });
        let at_cut = listed(&cut);
        assert_eq!(at_cut.len(), 1);
        assert_eq!(
            (at_cut[0].0.as_str(), at_cut[0].1),
            ("t1", HeldTaskState::Held)
        );
        assert!(cards_in(&cut.pre_cut).is_empty());
        assert_eq!(
            cards_in(&rx.try_iter().collect::<Vec<_>>()),
            [("t1".to_owned(), HeldTaskState::Released, at_cut[0].2 + 1)]
        );
        assert_eq!(state(&store, "t1"), HeldTaskState::Released);
    }

    #[test]
    fn held_tasks_sync_v1_an_answer_racing_the_cut_is_queued_after_it() {
        use enclos_protocol::held_task::HeldTaskAsk;
        let (_dir, hub, store, phone, rx) = fixture();
        let asked = HeldTask {
            ask: Some(HeldTaskAsk {
                decision: "Allow one more hour?".into(),
                blocked: "Both coding runs are used up.".into(),
                choices: vec!["Allow one fix".into(), "Keep paused".into()],
                recommended: Some(0),
                settled: false,
                asked: None,
                attachments: vec![],
            }),
            ..task("t1")
        };
        store
            .report_held_tasks(AGENT, &home_id(AGENT), &[asked])
            .unwrap();
        let answering = phone.clone();
        let cut = cut_racing(&hub, &phone, &rx, move |hub| {
            let store = hub.store().unwrap();
            hub.held_task_answer(
                &store,
                &answering,
                OWNER,
                &MessageId::new("tap").unwrap(),
                &resume("t1", 0),
                &HeldTaskAnswer::Choice { index: 0 },
            )
            .unwrap();
        });
        assert_eq!(listed(&cut), [("t1".to_owned(), HeldTaskState::Held, 0)]);
        assert!(cards_in(&cut.pre_cut).is_empty());
        assert_eq!(
            cards_in(&rx.try_iter().collect::<Vec<_>>()),
            [("t1".to_owned(), HeldTaskState::Answered, 1)]
        );
    }

    /// A resume confirmed during a cut is queued after it, its result with
    /// the card as recorded; a replay of the same request later gets the
    /// card as it is then, never the older one it was first answered with.
    #[test]
    fn held_tasks_sync_v1_a_resume_racing_the_cut_and_its_replay_carry_no_older_card() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, _from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        let cut = cut_racing(&hub, &phone, &rx, move |hub| {
            let store = hub.store().unwrap();
            hub.held_task_resumed(&store, AGENT, &connection, &sent);
        });
        let at_cut = listed(&cut);
        assert_eq!(at_cut.len(), 1);
        assert_eq!(at_cut[0].1, HeldTaskState::Held);
        assert!(cards_in(&cut.pre_cut).is_empty());
        let after: Vec<ToDevice> = rx.try_iter().collect();
        assert_eq!(
            cards_in(&after),
            [("t1".to_owned(), HeldTaskState::Resumed, at_cut[0].2 + 1)]
        );
        let Some(ToDevice::HeldTaskResult { held_task, .. }) = after.last() else {
            panic!("the result last, not {after:?}");
        };
        assert_eq!(
            (held_task.state, held_task.revision),
            (HeldTaskState::Resumed, at_cut[0].2 + 1)
        );

        // Held again by the runtime, then a cut with the newer card.
        hub.held_tasks_report(
            &store,
            AGENT,
            vec![HeldTask {
                revision: HeldTaskRevision::new("e:8").unwrap(),
                ..task("t1")
            }],
        )
        .unwrap();
        let cut = sync_cut(&hub, &store, &phone, &rx);
        let again = listed(&cut);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].1, HeldTaskState::Held);
        assert!(again[0].2 > at_cut[0].2 + 1);
        // The device asks again with the same request: its kept answer had
        // the resumed card, older than what the snapshot gave it.
        hub.held_task_resume(
            &store,
            &phone,
            OWNER,
            MessageId::new("tap").unwrap(),
            resume("t1", 0),
        )
        .unwrap();
        let ToDevice::HeldTaskResult { held_task, .. } = next(&rx) else {
            panic!("the replayed result");
        };
        assert_eq!(
            (held_task.state, held_task.revision),
            (HeldTaskState::Held, again[0].2)
        );
    }

    /// An expiry the store could not take yet makes a cut incomplete; each
    /// card still reaches the device on its own, and the expiry, once
    /// taken, is not dropped by the next complete snapshot.
    #[test]
    fn held_tasks_sync_v1_an_owed_expiry_is_incomplete_then_kept_once_taken() {
        let (_dir, hub, store, phone, rx) = fixture();
        store
            .report_held_tasks(AGENT, &home_id(AGENT), &[task("t1")])
            .unwrap();
        let revision = store.held_task(AGENT, "t1").unwrap().unwrap().info.revision;
        block_writes(&hub);
        let _plugin = fake_plugin(&hub, vec![Capability::Typing]);
        unblock_writes(&hub);
        let cut = sync_cut(&hub, &store, &phone, &rx);
        assert!(matches!(
            cut.snapshot,
            Ok(CompleteHeldTasksSnapshot::Incomplete(_))
        ));
        let HeldSyncPlan::Send {
            before,
            transaction,
            incomplete,
        } = plan_held_sync(cut, &MessageId::new("sync-1").unwrap(), &HELD_SYNC_LIMITS).unwrap()
        else {
            panic!("a plan to send");
        };
        assert!(incomplete.is_some());
        assert_eq!(
            cards_in(&before),
            [("t1".to_owned(), HeldTaskState::Held, revision)]
        );
        let transaction: Vec<ToDevice> = transaction
            .unwrap()
            .iter()
            .map(|plain| {
                enclos_protocol::device::decode_to_device(plain)
                    .unwrap()
                    .body
            })
            .collect();
        assert!(matches!(
            transaction.as_slice(),
            [
                ToDevice::HeldTasksSyncBegin { .. },
                ToDevice::HeldTasksSyncEnd {
                    count: 0,
                    complete: false,
                    ..
                }
            ]
        ));

        hub.expire_held_resumes(&store);
        let cut = sync_cut(&hub, &store, &phone, &rx);
        assert!(listed(&cut).is_empty());
        let HeldSyncPlan::Send { before, .. } =
            plan_held_sync(cut, &MessageId::new("sync-2").unwrap(), &HELD_SYNC_LIMITS).unwrap()
        else {
            panic!("a plan to send");
        };
        assert_eq!(
            cards_in(&before),
            [("t1".to_owned(), HeldTaskState::Expired, revision + 1)],
            "the expiry's card goes before `begin`"
        );
    }

    #[test]
    fn held_tasks_sync_v1_an_unrecorded_resume_makes_the_cut_incomplete() {
        let (_dir, hub, store, phone, rx) = fixture();
        let (_plugin, _from_bridge, connection, sent) = sent_resume(&hub, &store, &phone, &rx);
        block_writes(&hub);
        hub.held_task_resumed(&store, AGENT, &connection, &sent);
        unblock_writes(&hub);
        let cut = sync_cut(&hub, &store, &phone, &rx);
        assert!(matches!(
            cut.snapshot,
            Ok(CompleteHeldTasksSnapshot::Incomplete(_))
        ));
        assert_eq!(cut.pre_cut, [notice("tap")]);
        assert_eq!(
            cut.fallback
                .iter()
                .map(|c| (c.task.as_str(), c.state))
                .collect::<Vec<_>>(),
            [("t1", HeldTaskState::Held)]
        );
    }

    /// A complete snapshot drops only the `held`/`answered` cards queued
    /// before its cut that it lists at the same or a later revision.
    #[test]
    fn held_tasks_sync_v1_plan_drops_only_cards_the_snapshot_supersedes() {
        let (_dir, hub, store, phone, rx) = fixture();
        store
            .report_held_tasks(AGENT, &home_id(AGENT), &[task("t1"), task("t2")])
            .unwrap();
        let t1 = store.held_task(AGENT, "t1").unwrap().unwrap().info;
        let gone = HeldTaskInfo {
            task: HeldTaskId::new("t3").unwrap(),
            state: HeldTaskState::Released,
            ..t1.clone()
        };
        let unlisted = HeldTaskInfo {
            task: HeldTaskId::new("t4").unwrap(),
            ..t1.clone()
        };
        let result = ToDevice::HeldTaskResult {
            of: MessageId::new("tap").unwrap(),
            held_task: t1.clone(),
        };
        let queued = [
            ToDevice::HeldTask {
                held_task: t1.clone(),
            },
            ToDevice::HeldTask {
                held_task: gone.clone(),
            },
            result.clone(),
            ToDevice::HeldTask {
                held_task: unlisted.clone(),
            },
        ];
        {
            let devices = hub.devices.lock().unwrap();
            for frame in &queued {
                devices["phone"].1.send(frame.clone()).unwrap();
            }
        }
        let cut = sync_cut(&hub, &store, &phone, &rx);
        let HeldSyncPlan::Send {
            before,
            transaction,
            incomplete,
        } = plan_held_sync(cut, &MessageId::new("sync-1").unwrap(), &HELD_SYNC_LIMITS).unwrap()
        else {
            panic!("a plan to send");
        };
        assert_eq!(incomplete, None);
        assert_eq!(before, queued[1..]);
        let transaction: Vec<ToDevice> = transaction
            .unwrap()
            .iter()
            .map(|plain| {
                enclos_protocol::device::decode_to_device(plain)
                    .unwrap()
                    .body
            })
            .collect();
        let items: Vec<(u32, &str)> = transaction
            .iter()
            .filter_map(|frame| match frame {
                ToDevice::HeldTasksSyncItem {
                    index, held_task, ..
                } => Some((*index, held_task.task.as_str())),
                _ => None,
            })
            .collect();
        assert_eq!(items, [(0, "t1"), (1, "t2")]);
        assert!(matches!(
            transaction.last(),
            Some(ToDevice::HeldTasksSyncEnd {
                count: 2,
                complete: true,
                ..
            })
        ));
    }

    /// Staged bytes and preparation time are bounded: past either, `end`
    /// says `complete: false` and each card goes on its own instead.
    #[test]
    fn held_tasks_sync_v1_staging_bounds_end_it_incomplete() {
        let (_dir, hub, store, phone, rx) = fixture();
        store
            .report_held_tasks(AGENT, &home_id(AGENT), &[task("t1"), task("t2")])
            .unwrap();
        let tight_bytes = HeldSyncLimits {
            bytes: 64,
            prepare: Duration::from_secs(5),
        };
        let mut cut = sync_cut(&hub, &store, &phone, &rx);
        cut.at = Instant::now() - Duration::from_secs(1);
        let slow = HeldSyncLimits {
            bytes: usize::MAX,
            prepare: Duration::from_millis(1),
        };
        for (cut, limits) in [
            (sync_cut(&hub, &store, &phone, &rx), &tight_bytes),
            (cut, &slow),
        ] {
            let HeldSyncPlan::Send {
                before,
                transaction,
                incomplete,
            } = plan_held_sync(cut, &MessageId::new("sync-1").unwrap(), limits).unwrap()
            else {
                panic!("a plan to send");
            };
            assert!(incomplete.is_some());
            assert_eq!(
                cards_in(&before)
                    .into_iter()
                    .map(|(task, _, _)| task)
                    .collect::<Vec<_>>(),
                ["t1", "t2"]
            );
            assert_eq!(transaction.unwrap().len(), 2, "begin and end alone");
        }
    }
}
