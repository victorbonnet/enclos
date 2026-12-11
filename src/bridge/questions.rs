//! Durable native questions and bounded, connection-fenced answer receipts.
use super::*;
use std::collections::{HashSet, VecDeque};
use std::time::Instant;

use super::super::store::{QuestionChange, QuestionStoreError, Settlement, StoredQuestion};
use enclos_protocol::QuestionId;
use enclos_protocol::plugin::{ErrorBody, ErrorCode};
use enclos_protocol::question::{
    MAX_SYNC_QUESTIONS, QuestionAnswer, QuestionDefinition, QuestionInfo, QuestionState,
};
use sha2::{Digest, Sha256};

/// Answers in flight to agents, for all people together.
const MAX_PENDING: usize = 256;
/// Answers in flight for one person: one person's stalled agent cannot
/// hold another person's answers back.
const MAX_PENDING_PER_PERSON: usize = 16;
const MAX_COMPLETED: usize = 128;
const TIMEOUT: Duration = Duration::from_secs(25);
const FRAME_BUDGET: usize = 60 * 1024;
/// A pending question of an agent whose channel is not connected expires
/// this long after it was asked. Twice the runtime's wait enclos sets
/// (Hermes: `runtime::hermes::CLARIFY_TIMEOUT_SECONDS`): by then no runtime
/// still waits for it, and a channel that does reconnect is asked first
/// (`question.sync`).
const UNCONNECTED_LIFETIME_SECONDS: i64 = 2 * 60 * 60;
/// How often the bridge looks for such questions.
const SWEEP: Duration = Duration::from_secs(60);

/// What a paired device asks: this answer, to this question, at this revision.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct AnswerRequest {
    pub question: QuestionId,
    pub revision: u64,
    pub answer: QuestionAnswer,
}

/// An agent's channel and the connection it spoke on.
#[derive(Clone, Copy)]
pub(super) struct Origin<'a> {
    pub agent: &'a str,
    pub connection: &'a str,
}

/// A `question.update` from a channel.
pub(super) struct Update {
    pub question: QuestionId,
    pub state: QuestionState,
    pub answer: Option<QuestionAnswer>,
    pub of: Option<MessageId>,
}

struct Pending {
    device: String,
    person: String,
    agent: String,
    connection: String,
    original: MessageId,
    request: AnswerRequest,
    started: Instant,
}

#[derive(Default)]
pub(super) struct QuestionRequests {
    connections: HashMap<String, String>,
    /// Device support is declared on each authenticated connection, not
    /// inferred from the agent or persisted with the pairing.
    scope_devices: std::collections::HashSet<String>,
    pending: HashMap<String, Pending>,
    // Keep ambiguous outcomes too: replaying a device packet must never resend an answer.
    completed: VecDeque<(String, AnswerRequest, ToDevice)>,
    swept: Option<Instant>,
}

fn failure(of: MessageId, code: ErrorCode, message: impl Into<String>) -> ErrorBody {
    ErrorBody {
        of: Some(of),
        code,
        message: message.into(),
    }
}

fn rpc_id(device: &str, person: &str, original: &MessageId) -> MessageId {
    let bytes =
        serde_json::to_vec(&(device, person, original.as_str())).expect("strings serialize");
    let suffix: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    MessageId::new(format!("question-{suffix}")).expect("bounded digest")
}

/// Whether a character is whitespace to Python's `str.split` and `lstrip`,
/// which Hermes parses commands with: Unicode's whitespace and also the
/// separators U+001C to U+001F, which Rust's `char::is_whitespace` is not.
fn python_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1C}'..='\u{1F}').contains(&c)
}

/// Whether a runtime reads `text` as one of its commands that decide or
/// skip approvals: `/approve`, `/deny`, `/yolo` (no approval for the rest
/// of the session) or `/approvals` (sets the approval mode, `off`
/// included), in any case, with or without arguments or an `@name` suffix,
/// after any leading `@image:`, `@file:` or `@url:` lines (Hermes's own
/// parsing of a command message, `MessageEvent.get_command`). The bridge
/// passes none on, whoever types it: a message carries no proof of its
/// person the plugin could check, and the runtime reads it from whoever the
/// plugin names, so runtime approvals are decided with the app's buttons,
/// whose decisions the bridge signs (ADR 0060). The channel answers them
/// itself too, read with Hermes's own parser and aliases; this is the
/// bridge's own line, for a channel that does not.
pub(super) fn typed_approval(text: &str) -> bool {
    let mut rest = text.trim_start_matches(python_space);
    while ["@image:", "@file:", "@url:"].iter().any(|prefix| {
        rest.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    }) {
        rest = rest.split_once('\n').map_or("", |(_, after)| after);
        rest = rest.trim_start_matches(python_space);
    }
    let Some(name) = rest
        .split(python_space)
        .find(|word| !word.is_empty())
        .and_then(|word| word.strip_prefix('/'))
    else {
        return false;
    };
    let name = name.to_lowercase();
    matches!(
        name.split('@').next(),
        Some("approve" | "deny" | "yolo" | "approvals")
    )
}

/// Whether a settlement is what `requested` asked for.
fn settles_as(
    requested: &QuestionAnswer,
    state: QuestionState,
    answer: Option<&QuestionAnswer>,
) -> bool {
    match requested {
        QuestionAnswer::Skip => state == QuestionState::Skipped && answer.is_none(),
        requested => state == QuestionState::Answered && answer == Some(requested),
    }
}

fn canonical_answer(mut answer: QuestionAnswer) -> QuestionAnswer {
    if let QuestionAnswer::Choices { indices } = &mut answer {
        indices.sort_unstable();
    }
    answer
}

fn bounded(body: &ToDevice) -> bool {
    let id = MessageId::new("x".repeat(128)).expect("bounded id");
    encode_line(&Envelope::new(id, body)).len() <= FRAME_BUDGET
}

fn remember(requests: &mut QuestionRequests, key: String, pending: &Pending, response: ToDevice) {
    requests
        .completed
        .push_back((key, pending.request.clone(), response));
    while requests.completed.len() > MAX_COMPLETED {
        requests.completed.pop_front();
    }
}

/// The device requests a terminal `info` closes. `exact` is the request the
/// channel says it resolved, and the connection it said so on: only that
/// one, when the settlement is what it asked, gets a receipt; the others
/// get a conflict. A broadcast that matches a request leaves it waiting for
/// its own receipt.
fn receipts(
    requests: &mut QuestionRequests,
    agent: &str,
    info: &QuestionInfo,
    exact: Option<(&MessageId, &str)>,
    conflict: bool,
) -> Vec<(Pending, ToDevice)> {
    let question = &info.definition.id;
    let keys: Vec<_> = requests
        .pending
        .iter()
        .filter(|(_, pending)| pending.agent == agent && pending.request.question == *question)
        .map(|(key, _)| key.clone())
        .collect();
    let mut replies = Vec::new();
    for key in keys {
        let pending = requests.pending.get(&key).expect("looked up");
        let expected = settles_as(&pending.request.answer, info.state, info.answer.as_ref());
        // A native watcher may publish before the resolving RPC returns. Its
        // broadcast updates the card but cannot confirm the matching answer.
        if exact.is_none() && expected {
            continue;
        }
        let pending = requests.pending.remove(&key).expect("looked up");
        let receipt = !conflict
            && exact.is_some_and(|(of, connection)| {
                of.as_str() == key && pending.connection == connection
            })
            && expected;
        let response = if receipt {
            ToDevice::QuestionResult {
                of: pending.original.clone(),
                question: info.clone(),
            }
        } else {
            ToDevice::Error(failure(
                pending.original.clone(),
                ErrorCode::Conflict,
                "This question was settled. Its current state is shown in the conversation.",
            ))
        };
        remember(requests, key, &pending, response.clone());
        replies.push((pending, response));
    }
    replies
}

/// Poison outbox entries are acknowledged with an explicit error; a failed transaction is retried.
pub(super) fn acknowledge_question(
    writer: &mut PluginWriter,
    id: &MessageId,
    result: Result<(), QuestionStoreError>,
) {
    match result {
        Ok(()) => {
            let _ = writer.ack(id);
        }
        Err(QuestionStoreError::Sql(error)) => {
            eprintln!("enclos app: could not persist a question: {error}")
        }
        Err(error) => {
            let code = match error {
                QuestionStoreError::Unknown => ErrorCode::NotFound,
                QuestionStoreError::Conflict => ErrorCode::Conflict,
                // The channel denies such a runtime approval at once.
                QuestionStoreError::NotAllowed(_) => ErrorCode::NotAllowed,
                _ => ErrorCode::BadMessage,
            };
            let _ = writer.send(FromBridge::Error(failure(
                id.clone(),
                code,
                error.to_string(),
            )));
            let _ = writer.ack(id);
        }
    }
}

/// An ask the bridge could not save is refused rather than left in the
/// channel's outbox until it reconnects: the channel then sends the
/// question as text, so the agent does not wait on a question nobody sees.
pub(super) fn acknowledge_ask(
    writer: &mut PluginWriter,
    id: &MessageId,
    result: Result<(), QuestionStoreError>,
) {
    let result = result.map_err(|error| match error {
        QuestionStoreError::Sql(error) => {
            eprintln!("enclos app: could not save a question: {error}");
            QuestionStoreError::Invalid("The bridge could not save the question.".into())
        }
        error => error,
    });
    acknowledge_question(writer, id, result);
}

impl Hub {
    pub(super) fn question_device_capabilities(&self, device: &str, capabilities: &[Capability]) {
        let mut requests = self.questions.lock().expect("not poisoned");
        if capabilities.contains(&Capability::RuntimeApprovalScopes) {
            requests.scope_devices.insert(device.into());
        } else {
            requests.scope_devices.remove(device);
        }
    }

    pub(super) fn question_supported_by_device(
        &self,
        device: &str,
        question: &QuestionDefinition,
    ) -> bool {
        question
            .approval
            .as_ref()
            .is_none_or(|approval| approval.scopes.is_none())
            || self
                .questions
                .lock()
                .expect("not poisoned")
                .scope_devices
                .contains(device)
    }

    /// Whether `person`'s devices get `question`'s structured card and active
    /// prompt surfaces. A runtime approval's controls are the host's person's
    /// alone; a pending ordinary question is shown only while `person` may
    /// currently talk to its agent (`may_talk_to_with_host`), so an
    /// unauthorized person is not offered answer controls they cannot use.
    /// Settled ordinary questions remain visible as historical records.
    pub(super) fn shows_question_with_host(
        &self,
        host: Option<&str>,
        person: &str,
        question: &QuestionInfo,
    ) -> bool {
        if question.definition.approval.is_some() {
            return host == Some(person);
        }
        question.state != QuestionState::Pending
            || self.may_talk_to_with_host(host, person, &question.agent)
    }

    /// Whether `person`'s devices must withhold the complete active pending
    /// question event (card, message text, push, open item, and unarchive),
    /// without a placeholder. Settled ordinary questions remain readable as
    /// history, and runtime approvals keep their history text for non-host
    /// readers.
    pub(super) fn withholds_question_event_with_host(
        &self,
        host: Option<&str>,
        person: &str,
        question: &QuestionInfo,
    ) -> bool {
        question.definition.approval.is_none()
            && question.state == QuestionState::Pending
            && !self.shows_question_with_host(host, person, question)
    }

    #[cfg(test)]
    pub(super) fn shows_question(&self, person: &str, question: &QuestionInfo) -> bool {
        let Ok(host) = self.known_host() else {
            return false;
        };
        self.shows_question_with_host(host.as_deref(), person, question)
    }

    /// A channel connected. One without the `questions` capability cannot
    /// answer the cards it left, and one without `runtime_approvals` the
    /// runtime approvals it left (a runtime that lost its native API, or one
    /// replaced): they expire now rather than wait for an answer that cannot
    /// be given.
    pub(super) fn question_connected(
        &self,
        store: Option<&Store>,
        origin: Origin,
        capabilities: &[Capability],
    ) {
        self.questions
            .lock()
            .expect("not poisoned")
            .connections
            .insert(origin.agent.into(), origin.connection.into());
        let Some(store) = store else { return };
        if !capabilities.contains(&Capability::Questions) {
            for id in store.pending_questions(origin.agent).unwrap_or_default() {
                if store
                    .question(&id)
                    .ok()
                    .flatten()
                    .is_some_and(|q| q.info.definition.approval.is_none())
                {
                    self.expire_question(store, origin.agent, &id);
                }
            }
        }
        if !capabilities.contains(&Capability::RuntimeApprovals) {
            for id in store.pending_approvals(origin.agent).unwrap_or_default() {
                self.expire_question(store, origin.agent, &id);
            }
        }
    }

    pub(super) fn sync_questions(
        &self,
        store: &Store,
        agent: &str,
        writer: &mut PluginWriter,
    ) -> Result<(), String> {
        let pending = store.pending_questions(agent).map_err(|e| e.to_string())?;
        for batch in pending.chunks(MAX_SYNC_QUESTIONS) {
            writer
                .send(FromBridge::QuestionSync {
                    questions: batch.to_vec(),
                })
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn current_connection(
        requests: &QuestionRequests,
        origin: Origin,
    ) -> Result<(), QuestionStoreError> {
        if requests
            .connections
            .get(origin.agent)
            .is_some_and(|current| current == origin.connection)
        {
            Ok(())
        } else {
            Err(QuestionStoreError::Invalid(
                "The question belongs to an old connection.".into(),
            ))
        }
    }

    pub(super) fn question_ask(
        &self,
        store: &Store,
        origin: Origin,
        conversation: &ConversationId,
        question: &QuestionDefinition,
        id: &MessageId,
    ) -> Result<(), QuestionStoreError> {
        if let Some(approval) = &question.approval
            && !self
                .plugins
                .lock()
                .expect("not poisoned")
                .get(origin.agent)
                .is_some_and(|plugin| {
                    plugin.capabilities.contains(&Capability::RuntimeApprovals)
                        && (approval.scopes.is_none()
                            || plugin
                                .capabilities
                                .contains(&Capability::RuntimeApprovalScopes))
                })
        {
            return Err(QuestionStoreError::Invalid(
                "The runtime has not negotiated these native runtime approvals or their scopes."
                    .into(),
            ));
        }
        question.validate().map_err(QuestionStoreError::Invalid)?;
        // Refuse before persistence if a future fallback renderer exceeds the device frame.
        let introduction = || {
            ToDevice::Message(ConversationMessage {
                heard: None,
                spoken: false,
                suggested_replies: Vec::new(),
                conversation: conversation.clone(),
                agent: origin.agent.into(),
                from: "agent".into(),
                text: question.fallback_text(),
                kind: if question.approval.is_some() {
                    "runtime_approval"
                } else {
                    "question"
                }
                .into(),
                time: i64::MAX,
                seq: i64::MAX,
                attachments: vec![],
                question: Some(question.id.clone()),
                held_task: None,
                task_event: None,
            })
        };
        if !bounded(&introduction()) {
            return Err(QuestionStoreError::Invalid(
                "The readable question history exceeds the device frame limit.".into(),
            ));
        }
        let requests = self.questions.lock().expect("not poisoned");
        Self::current_connection(&requests, origin)?;
        let host = store.host_person()?;
        let change = store.ask_question(
            origin.agent,
            conversation,
            question,
            id.as_str(),
            host.as_deref(),
        )?;
        drop(requests);
        // A question waits for the person: an archived conversation comes
        // back to the active Inbox first (ADR 0049), or nobody would see it.
        // Do not unarchive when the complete pending event is withheld from
        // an unauthorized person.
        if !self.withholds_question_event_with_host(
            host.as_deref(),
            &change.question.owner,
            &change.question.info,
        ) && let Err(e) = self.unarchive_for_request(store, conversation.as_str())
        {
            eprintln!("enclos app: a question's conversation could not be unarchived: {e}");
        }
        self.publish_question(store, change);
        Ok(())
    }

    /// The only source of a successful device receipt is this matching native result.
    pub(super) fn question_update(
        &self,
        store: &Store,
        origin: Origin,
        update: Update,
        id: &MessageId,
    ) -> Result<(), QuestionStoreError> {
        let Update {
            question,
            state,
            answer,
            of,
        } = update;
        let answer = answer.map(canonical_answer);
        let mut requests = self.questions.lock().expect("not poisoned");
        Self::current_connection(&requests, origin)?;
        let correlated = of.as_ref().and_then(|id| requests.pending.get(id.as_str()));
        if let Some(pending) = correlated
            && (pending.agent != origin.agent
                || pending.connection != origin.connection
                || pending.request.question != question)
        {
            return Err(QuestionStoreError::Invalid(
                "The native question receipt does not match its request.".into(),
            ));
        }
        let confirmed = correlated
            .is_some_and(|pending| settles_as(&pending.request.answer, state, answer.as_ref()));
        let settlement = Settlement {
            state,
            answer,
            confirmed,
        };
        let (change, conflict) =
            match store.settle_question(origin.agent, &question, settlement, id.as_str()) {
                Ok(change) => (change, false),
                Err(QuestionStoreError::Conflict) => {
                    let current = store
                        .question(&question)?
                        .filter(|q| q.info.agent == origin.agent)
                        .ok_or(QuestionStoreError::Unknown)?;
                    if !current.info.state.is_terminal() {
                        return Err(QuestionStoreError::Conflict);
                    }
                    // An orphaned outbox ask can be expired after reconnect even if its earlier
                    // terminal update was already stored. Preserve the first native settlement.
                    (
                        QuestionChange {
                            question: current,
                            message: None,
                        },
                        true,
                    )
                }
                Err(error) => return Err(error),
            };
        let info = change.question.info.clone();
        let replies = if info.state.is_terminal() {
            let exact = of.as_ref().map(|of| (of, origin.connection));
            receipts(&mut requests, origin.agent, &info, exact, conflict)
        } else {
            Vec::new()
        };
        drop(requests);
        // Metadata and history always precede the receipt, including the losing phone's state.
        self.publish_question(store, change);
        self.deliver_replies(store, replies);
        Ok(())
    }

    /// The bridge closes a question itself: its channel cannot answer it.
    fn expire_question(&self, store: &Store, agent: &str, id: &QuestionId) {
        let Ok(message) = new_id() else { return };
        let mut requests = self.questions.lock().expect("not poisoned");
        let settlement = Settlement::reported(QuestionState::Expired, None);
        let change = match store.settle_question(agent, id, settlement, &message) {
            Ok(change) => change,
            Err(error) => {
                eprintln!("enclos app: could not expire question {id}: {error}");
                return;
            }
        };
        let replies = receipts(&mut requests, agent, &change.question.info, None, false);
        drop(requests);
        self.publish_question(store, change);
        self.deliver_replies(store, replies);
    }

    fn deliver_replies(&self, store: &Store, replies: Vec<(Pending, ToDevice)>) {
        for (pending, response) in replies {
            self.deliver_question_device(
                store,
                &pending.device,
                &pending.person,
                &pending.request.question,
                response,
            );
        }
    }

    fn question_authority(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        id: &QuestionId,
        enforce_audience: bool,
    ) -> Result<StoredQuestion, ErrorCode> {
        // Foreign and unknown questions read the same, `not_found`; a
        // database the bridge cannot read is its fault, `internal`. Active
        // answers to an ordinary question also enforce the current audience
        // rule (`may_talk_to_with_host`), distinct from history reading.
        let storage = |e: rusqlite::Error| {
            eprintln!("enclos app: a question could not be checked: {e}");
            ErrorCode::Internal
        };
        if device.person != person
            || !store
                .devices()
                .map_err(storage)?
                .iter()
                .any(|d| d.id == device.id && d.person == person && d.noise_key == device.noise_key)
        {
            return Err(ErrorCode::NotFound);
        }
        let host = store.host_person().map_err(storage)?;
        let Some(question) = store.question(id).map_err(storage)? else {
            return Err(ErrorCode::NotFound);
        };
        if question.owner != person {
            return Err(ErrorCode::NotFound);
        }
        if question.info.definition.approval.is_some() {
            if host.as_deref() != Some(person) {
                return Err(ErrorCode::NotFound);
            }
        } else if enforce_audience
            && !self.may_talk_to_with_host(host.as_deref(), person, &question.info.agent)
        {
            return Err(ErrorCode::NotAllowed);
        }
        Ok(question)
    }

    pub(super) fn question_close(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        original: MessageId,
        question: QuestionId,
        revision: u64,
    ) -> Result<ToDevice, ErrorBody> {
        self.question_authority(store, device, person, &question, false)
            .map_err(|code| failure(original.clone(), code, "No such question."))?;
        store
            .close_expired_question(&question, revision, person, original.as_str())
            .map_err(|error| match error {
                QuestionStoreError::Sql(error) => {
                    eprintln!("enclos app: could not close a question reminder: {error}");
                    failure(
                        original.clone(),
                        ErrorCode::Internal,
                        "The request could not be closed. Reconnect and try again.",
                    )
                }
                QuestionStoreError::Unknown => {
                    failure(original.clone(), ErrorCode::NotFound, "No such question.")
                }
                error => failure(original.clone(), ErrorCode::Conflict, error.to_string()),
            })?;
        self.publish_open_items(store, person);
        Ok(ToDevice::QuestionClosed {
            of: original,
            question,
        })
    }

    #[cfg(test)]
    pub(super) fn question_answer(
        self: &Arc<Self>,
        store: &Store,
        device: &Device,
        person: &str,
        original: MessageId,
        request: AnswerRequest,
    ) -> Result<(), ErrorBody> {
        let scopes = self
            .questions
            .lock()
            .expect("not poisoned")
            .scope_devices
            .contains(&device.id);
        self.question_answer_on_connection(store, device, person, original, request, scopes)
    }

    pub(super) fn question_answer_on_connection(
        self: &Arc<Self>,
        store: &Store,
        device: &Device,
        person: &str,
        original: MessageId,
        request: AnswerRequest,
        scoped_approvals: bool,
    ) -> Result<(), ErrorBody> {
        let request = AnswerRequest {
            answer: canonical_answer(request.answer),
            ..request
        };
        let rpc = rpc_id(&device.id, person, &original);
        // No offline queue or reconnect retry. The answer is registered under
        // the agent's current connection and written through its plugin's own
        // lock, never with the plugins lock held: a plugin slow to read holds
        // up only those writing to it.
        let map_authority_error = |code: ErrorCode| match code {
            ErrorCode::Internal => failure(
                original.clone(),
                code,
                "The question could not be checked. Try again later.",
            ),
            ErrorCode::NotAllowed => {
                failure(original.clone(), code, "This agent is not shared with you.")
            }
            code => failure(original.clone(), code, "No such question."),
        };
        let current = self
            .question_authority(store, device, person, &request.question, true)
            .map_err(&map_authority_error)?;
        if !scoped_approvals
            && current
                .info
                .definition
                .approval
                .as_ref()
                .is_some_and(|a| a.scopes.is_some())
        {
            return Err(failure(
                original,
                ErrorCode::Unsupported,
                "This device has not negotiated native approval scopes. Use the runtime's instructions.",
            ));
        }
        let found = {
            let plugins = self.plugins.lock().expect("not poisoned");
            plugins
                .get(&current.info.agent)
                .map(|plugin| (Arc::clone(&plugin.out), plugin.capabilities.clone()))
        };
        let mut requests = self.questions.lock().expect("not poisoned");
        request
            .answer
            .validate(&current.info.definition)
            .map_err(|e| failure(original.clone(), ErrorCode::BadMessage, e))?;
        if let Some((_, previous, response)) = requests
            .completed
            .iter()
            .find(|(key, _, _)| key == rpc.as_str())
        {
            if previous != &request {
                return Err(failure(
                    original,
                    ErrorCode::Conflict,
                    "A request id cannot be reused for another question answer.",
                ));
            }
            let response = response.clone();
            drop(requests);
            self.deliver_question_device(store, &device.id, person, &request.question, response);
            return Ok(());
        }
        if let Some(previous) = requests.pending.get(rpc.as_str()) {
            return if previous.request == request {
                Ok(())
            } else {
                Err(failure(
                    original,
                    ErrorCode::Conflict,
                    "A request id cannot be reused for another question answer.",
                ))
            };
        }
        if current.info.state != QuestionState::Pending || current.info.revision != request.revision
        {
            drop(requests);
            self.deliver_question_device(
                store,
                &device.id,
                person,
                &request.question,
                ToDevice::Question {
                    question: current.info,
                },
            );
            return Err(failure(
                original,
                ErrorCode::Conflict,
                "This question has changed. Review its current state.",
            ));
        }
        // Until the answer is written to the channel, a refusal is certain:
        // nothing was sent, and answering again is safe (`agent_unavailable`).
        let Some((out, capabilities)) = found else {
            return Err(failure(
                original,
                ErrorCode::AgentUnavailable,
                "The agent is disconnected. Nothing was sent; answer again when it is back.",
            ));
        };
        let capability = if let Some(approval) = &current.info.definition.approval {
            if approval.scopes.is_some() {
                Capability::RuntimeApprovalScopes
            } else {
                Capability::RuntimeApprovals
            }
        } else {
            Capability::Questions
        };
        if !capabilities.contains(&capability)
            || (current.info.definition.approval.is_some()
                && !capabilities.contains(&Capability::RuntimeApprovals))
        {
            return Err(failure(
                original,
                ErrorCode::Unsupported,
                "This runtime does not support native app answers.",
            ));
        }
        if current.info.definition.approval.is_some() && self.approval_key.is_none() {
            return Err(failure(
                original,
                ErrorCode::Unsupported,
                "This bridge has no key to sign runtime approvals with. Nothing was sent.",
            ));
        }
        let in_flight = requests
            .pending
            .values()
            .filter(|pending| pending.person == person)
            .count();
        if in_flight >= MAX_PENDING_PER_PERSON || requests.pending.len() >= MAX_PENDING {
            return Err(failure(
                original,
                ErrorCode::AgentUnavailable,
                "Too many question answers are in progress. Nothing was sent; try again shortly.",
            ));
        }
        let connection = requests
            .connections
            .get(&current.info.agent)
            .cloned()
            .ok_or_else(|| {
                failure(
                    original.clone(),
                    ErrorCode::AgentUnavailable,
                    "The agent is disconnected. Nothing was sent.",
                )
            })?;
        requests.pending.insert(
            rpc.to_string(),
            Pending {
                device: device.id.clone(),
                person: person.into(),
                agent: current.info.agent.clone(),
                connection,
                original: original.clone(),
                request: request.clone(),
                started: Instant::now(),
            },
        );
        drop(requests);
        // A runtime approval's decision goes signed (ADR 0060): the plugin
        // acts on no other, so an agent speaking on its own plugin's socket
        // cannot approve its own command.
        let signed = match (&current.info.definition.approval, &request.answer) {
            (Some(approval), QuestionAnswer::Approval { action }) => {
                let decision = enclos_protocol::decision::Decision {
                    agent: &current.info.agent,
                    conversation: current.info.conversation.as_str(),
                    question: request.question.as_str(),
                    request: rpc.as_str(),
                    action: action.as_str(),
                    command: &approval.command,
                    reason: &approval.reason,
                    patterns: &approval.patterns,
                };
                Some(
                    self.approval_key
                        .as_ref()
                        .expect("checked before the answer was registered")
                        .sign(&decision, now()),
                )
            }
            _ => None,
        };
        let mut out = out.lock().expect("not poisoned");
        // Pre-dispatch recheck of still-paired status, ownership, host
        // identity, and current audience rule immediately before writing to
        // the plugin socket.
        if let Err(error) = self
            .question_authority(store, device, person, &request.question, true)
            .map_err(&map_authority_error)
        {
            drop(out);
            self.questions
                .lock()
                .expect("not poisoned")
                .pending
                .remove(rpc.as_str());
            return Err(error);
        }
        let sent = out.writer.send_with_id(
            rpc.clone(),
            FromBridge::QuestionAnswer {
                conversation: current.info.conversation,
                question: request.question.clone(),
                answer: request.answer,
                signed,
            },
        );
        drop(out);
        if let Err(error) = sent {
            let mut requests = self.questions.lock().expect("not poisoned");
            let pending = requests.pending.remove(rpc.as_str());
            let error = failure(
                original,
                ErrorCode::Unconfirmed,
                format!(
                    "{error}. The outcome may be unknown; review this question before answering again."
                ),
            );
            if let Some(pending) = pending {
                remember(
                    &mut requests,
                    rpc.to_string(),
                    &pending,
                    ToDevice::Error(error.clone()),
                );
            }
            return Err(error);
        }
        Ok(())
    }

    fn deliver_question_device(
        &self,
        store: &Store,
        device: &str,
        person: &str,
        question: &QuestionId,
        response: ToDevice,
    ) {
        let Some(current) = store.question(question).ok().flatten() else {
            return;
        };
        if !bounded(&response) || current.owner != person {
            return;
        }
        let paired = store
            .devices()
            .unwrap_or_default()
            .iter()
            .any(|d| d.id == device && d.person == person);
        if paired
            && let Some((owner, sender, _)) = self.devices.lock().expect("not poisoned").get(device)
            && owner == person
            && self.question_supported_by_device(device, &current.info.definition)
        {
            let _ = sender.send(response);
        }
    }

    fn publish_question(&self, store: &Store, change: QuestionChange) {
        // Read the current owner and state; a Home may have been claimed since the original ask.
        let Some(current) = store
            .question(&change.question.info.definition.id)
            .ok()
            .flatten()
        else {
            return;
        };
        let question = ToDevice::Question {
            question: current.info.clone(),
        };
        if !bounded(&question) {
            return;
        }
        let message = change.message.map(|message| {
            ToDevice::Message(ConversationMessage {
                heard: None,
                spoken: false,
                suggested_replies: Vec::new(),
                question: message.question,
                held_task: None,
                task_event: None,
                conversation: current.info.conversation.clone(),
                agent: current.info.agent.clone(),
                from: "agent".into(),
                text: message.text,
                kind: message.kind,
                time: message.at,
                seq: message.seq,
                attachments: vec![],
            })
        });
        let shown = if current.info.definition.approval.is_none()
            && current.info.state != QuestionState::Pending
        {
            true
        } else {
            match store.host_person() {
                Ok(host) => {
                    self.shows_question_with_host(host.as_deref(), &current.owner, &current.info)
                }
                Err(e) => {
                    eprintln!(
                        "enclos app: question broadcast skipped: cannot read host person: {e}"
                    );
                    false
                }
            }
        };
        if !shown
            && current.info.definition.approval.is_none()
            && current.info.state == QuestionState::Pending
        {
            return;
        }
        // A question or a runtime approval waits for the person: one asked
        // while they are away reaches them as a push only when they are
        // currently authorized to see and answer it. Its later states do not,
        // nor does an ask the channel sends again once it is closed; one sent
        // again while it waits has the same `seq`, which the app shows once.
        if shown
            && let Some(ToDevice::Message(m)) = &message
            && matches!(m.kind.as_str(), "question" | "runtime_approval")
            && current.info.state == QuestionState::Pending
        {
            self.push_if_away(
                store,
                &current.owner,
                &m.agent,
                m.conversation.as_str(),
                m.seq,
                &format!("Needs you: {}", current.info.definition.text),
            );
        }
        let paired = store.devices().unwrap_or_default();
        let scoped = current
            .info
            .definition
            .approval
            .as_ref()
            .is_some_and(|a| a.scopes.is_some());
        // Registration and cleanup use the same devices -> questions order.
        let devices = self.devices.lock().expect("not poisoned");
        let scope_devices = self
            .questions
            .lock()
            .expect("not poisoned")
            .scope_devices
            .clone();
        for (device, (person, sender, _)) in devices.iter() {
            if person == &current.owner
                && paired
                    .iter()
                    .any(|d| d.id == *device && d.person == *person)
            {
                if shown && (!scoped || scope_devices.contains(device)) {
                    let _ = sender.send(question.clone());
                }
                if let Some(message) = &message
                    && bounded(message)
                {
                    let _ = sender.send(message.clone());
                }
            }
        }
        // Publishing the open-item snapshot takes the device routes lock again.
        drop(devices);
        self.publish_open_items(store, &current.owner);
    }

    pub(super) fn question_error(&self, store: &Store, origin: Origin, mut error: ErrorBody) {
        let Some(key) = error.of.as_ref().map(ToString::to_string) else {
            return;
        };
        let mut requests = self.questions.lock().expect("not poisoned");
        let Some(pending) = requests.pending.get(&key) else {
            return;
        };
        if pending.agent != origin.agent || pending.connection != origin.connection {
            return;
        }
        let pending = requests.pending.remove(&key).expect("looked up");
        error.of = Some(pending.original.clone());
        error.message = error.message.chars().take(1000).collect();
        let response = ToDevice::Error(error);
        remember(&mut requests, key, &pending, response.clone());
        drop(requests);
        self.deliver_replies(store, vec![(pending, response)]);
    }

    fn fail_questions(&self, store: &Store, origin: Option<Origin>) {
        let mut requests = self.questions.lock().expect("not poisoned");
        if let Some(origin) = origin
            && requests
                .connections
                .get(origin.agent)
                .is_some_and(|value| value == origin.connection)
        {
            requests.connections.remove(origin.agent);
        }
        let keys: Vec<_> = requests
            .pending
            .iter()
            .filter(|(_, p)| match origin {
                Some(origin) => p.agent == origin.agent && p.connection == origin.connection,
                None => p.started.elapsed() >= TIMEOUT,
            })
            .map(|(key, _)| key.clone())
            .collect();
        let mut replies = Vec::new();
        for key in keys {
            let pending = requests.pending.remove(&key).expect("looked up");
            let response = ToDevice::Error(failure(
                pending.original.clone(),
                ErrorCode::Unconfirmed,
                "The answer was not confirmed. The outcome may be unknown; review this question before answering again.",
            ));
            remember(&mut requests, key, &pending, response.clone());
            replies.push((pending, response));
        }
        drop(requests);
        self.deliver_replies(store, replies);
    }

    pub(super) fn question_disconnected(&self, store: &Store, origin: Origin) {
        self.fail_questions(store, Some(origin));
    }

    /// Times out answers in flight, and, once a [`SWEEP`], expires pending
    /// questions no channel can answer: an agent enclos no longer serves,
    /// or one whose channel stayed away longer than
    /// [`UNCONNECTED_LIFETIME_SECONDS`].
    pub(super) fn expire_questions(&self, store: &Store) {
        self.fail_questions(store, None);
        let connected: HashSet<String> = {
            let mut requests = self.questions.lock().expect("not poisoned");
            if requests.swept.is_some_and(|at| at.elapsed() < SWEEP) {
                return;
            }
            requests.swept = Some(Instant::now());
            requests.connections.keys().cloned().collect()
        };
        let cutoff = now() - UNCONNECTED_LIFETIME_SECONDS;
        for (agent, id, asked) in store.pending_questions_by_age().unwrap_or_default() {
            let served = self.serves(&agent);
            if !served || (!connected.contains(&agent) && asked < cutoff) {
                self.expire_question(store, &agent, &id);
            }
        }
    }
}

#[cfg(test)]
#[path = "question_tests.rs"]
mod tests;
