//! Held tasks' cards (ADR 0066; `docs/protocol.md`, Held tasks):
//! one per task an agent's runtime holds, in that agent's Home, with the
//! history messages that say when a task was held and when it no longer is,
//! stored together.
use super::*;
use enclos_protocol::held_task::{
    ANSWERED_IN_CONVERSATION, DecisionOwner, HeldTask, HeldTaskAsk, HeldTaskInfo, HeldTaskState,
    HoldEpisode, WaitsOn,
};
use enclos_protocol::{ConversationId, HeldTaskId, HeldTaskRevision};

/// A card as the bridge keeps it: what a device sees, the raw task's own
/// `waits_on` (the plugin legs' to read, which a device never sees on the
/// card), the runtime's own revision of the hold, which only the plugin is
/// sent, and who sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredHeldTask {
    pub info: HeldTaskInfo,
    /// The raw task's own `waits_on`, the plugin legs' to read, which a
    /// device never sees on the card.
    pub waits_on: WaitsOn,
    pub decision_owner: Option<DecisionOwner>,
    pub episode: Option<HoldEpisode>,
    pub runtime_revision: HeldTaskRevision,
    pub owner: String,
    recipient: Option<String>,
    /// An unresolved answer recorded by an earlier development build.
    pub prior_answer_unresolved: bool,
    alert_fence: Option<AlertFence>,
}

/// Only source-owned episode identity is eligible for a reminder. The
/// observation token proves continuity between reports. Episode identity
/// comes from the source.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct AlertFence {
    person: String,
    observation: String,
    source: String,
    episode: Option<(HeldTaskRevision, i64)>,
    reminder_compatible: bool,
    released: bool,
}

pub struct HeldAlertAdmission<'a> {
    pub reminders: bool,
    pub observation: &'a str,
    pub source: &'a str,
    pub person: Option<&'a str>,
    pub invalid_episodes: Option<&'a std::collections::HashSet<HeldTaskId>>,
}

pub struct HeldAttachmentAdmission<'a> {
    pub task: &'a HeldTaskId,
    pub card_revision: u64,
}

// Held IDs are only recorded inside a held ask. Ordinary IDs are only
// recorded in the message attachment table and use a different file namespace.
const HELD_FILES: &str = "FROM held_tasks h, json_each(
         CASE WHEN json_valid(h.body) THEN h.body ELSE '{}' END, '$.ask.attachments'
     ) file WHERE h.state='held' AND h.alert_fence IS NOT NULL AND json_type(
         CASE WHEN json_valid(h.body) THEN h.body ELSE '{}' END, '$.episode'
     )='object'";

impl StoredHeldTask {
    fn person_decision(&self, person: &str) -> bool {
        self.decision_owner == Some(DecisionOwner::Person) && self.visible_to(person)
    }

    pub fn same_alert_fence(&self, expected: &Self) -> bool {
        self.alert_fence.is_some() && self.alert_fence == expected.alert_fence
    }

    pub fn matches_alert_episode(&self, person: &str, episode: &HoldEpisode) -> bool {
        self.person_decision(person)
            && self.episode.as_ref() == Some(episode)
            && self.alert_fence.as_ref().is_some_and(|fence| {
                fence.person == person
                    && fence.reminder_compatible
                    && !fence.released
                    && fence.episode.as_ref().is_some_and(|(id, start)| {
                        *id == episode.id && *start == episode.started_at
                    })
            })
    }

    pub fn visible_to(&self, person: &str) -> bool {
        self.owner == person
            && (self.decision_owner.is_none() || self.recipient.as_deref() == Some(person))
    }
}
/// A card that changed, and the history message the change added, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldTaskChange {
    pub card: StoredHeldTask,
    pub message: Option<Message>,
    pub quiet_fallback: bool,
}

/// Result of taking a strict, consistent `held`+`answered` snapshot for a
/// `held_tasks.sync.v1` transaction inside one SQLite read transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompleteHeldTasksSnapshot {
    /// Every in-scope row was read, classified, and validated with no omissions.
    Complete(Vec<StoredHeldTask>),
    /// The caller is not the host's current person (no authoritative transaction).
    NotHost,
    /// The device is no longer paired with its authenticated keys.
    NotAuthorized,
    /// One or more rows were unreadable, unclassifiable, ambiguous in scope,
    /// duplicate, or exceeded the transaction item bound. Never emit `complete: true`.
    Incomplete(String),
}

const HELD_COLUMNS: &str =
    "SELECT h.agent, h.conversation, h.body, h.state, h.revision, c.owner, h.task, h.answer, r.person,
            h.conditional_answer_revision IS NOT NULL, h.alert_fence
     FROM held_tasks h JOIN conversations c ON c.id = h.conversation
     LEFT JOIN held_decision_recipients r ON r.agent=h.agent AND r.task=h.task";

/// A state a card is stored in: never [`HeldTaskState::Unknown`], which
/// only a device reads, for a state from a newer bridge.
fn state_text(state: HeldTaskState) -> &'static str {
    match state {
        HeldTaskState::Held => "held",
        HeldTaskState::Answered => "answered",
        HeldTaskState::Resumed => "resumed",
        HeldTaskState::Released => "released",
        HeldTaskState::Expired => "expired",
        HeldTaskState::Unknown => unreachable!("the bridge never stores an unknown state"),
    }
}

fn state_of(text: &str) -> Option<HeldTaskState> {
    match text {
        "held" => Some(HeldTaskState::Held),
        "answered" => Some(HeldTaskState::Answered),
        "resumed" => Some(HeldTaskState::Resumed),
        "released" => Some(HeldTaskState::Released),
        "expired" => Some(HeldTaskState::Expired),
        _ => None,
    }
}

/// A card row, or why it no longer reads (`Err`): a body or state an
/// earlier build wrote that this one refuses.
type Row = Result<StoredHeldTask, String>;

fn read_card(row: &rusqlite::Row) -> rusqlite::Result<Row> {
    let body: String = row.get(2)?;
    let state: String = row.get(3)?;
    let revision: i64 = row.get(4)?;
    let conversation: String = row.get(1)?;
    let agent: String = row.get(0)?;
    let owner: String = row.get(5)?;
    let answer: Option<String> = row.get(7)?;
    let task: HeldTask = match serde_json::from_str(&body) {
        Ok(task) => task,
        Err(e) => return Ok(Err(format!("its body does not read: {e}"))),
    };
    let key: String = row.get(6)?;
    if task.task.as_str() != key {
        return Ok(Err("its task does not match the stored key".into()));
    }
    let Some(state) = state_of(&state) else {
        return Ok(Err(format!("its state {state:?} is unknown")));
    };
    let (Ok(conversation), Ok(revision)) =
        (ConversationId::new(conversation), u64::try_from(revision))
    else {
        return Ok(Err("its conversation or revision does not read".into()));
    };
    Ok(Ok(StoredHeldTask {
        info: HeldTaskInfo {
            agent,
            conversation,
            task: task.task,
            title: task.title,
            assignee: task.assignee,
            reason: task.reason,
            last_error: task.last_error,
            since: task.since,
            resume: task.resume,
            resumable: task.resumable,
            // A device never reads `settled` (the card's state says it) or
            // `asked`.
            ask: task.ask.map(|mut ask| {
                if state != HeldTaskState::Held {
                    ask.attachments.clear();
                }
                ask.for_device()
            }),
            answer: answer.filter(|_| state == HeldTaskState::Answered),
            state,
            revision,
        },
        waits_on: task.waits_on,
        decision_owner: task.decision_owner,
        episode: task.episode.and_then(Result::ok),
        runtime_revision: task.revision,
        owner,
        recipient: row.get(8)?,
        prior_answer_unresolved: row.get(9)?,
        alert_fence: match row.get_ref(10)? {
            rusqlite::types::ValueRef::Text(text) => serde_json::from_slice(text).ok(),
            _ => None,
        },
    }))
}

/// `row`, or `None` for one that no longer reads, said on stderr: one such
/// row is left out of every read rather than failing it, which would end
/// every sync of its owner and refuse every report of its agent. The next
/// report that lists its task writes it again.
fn usable(row: rusqlite::Result<Row>) -> rusqlite::Result<Option<StoredHeldTask>> {
    match row? {
        Ok(card) => Ok(Some(card)),
        Err(why) => {
            eprintln!("enclos app: a held task's card is left out: {why}");
            Ok(None)
        }
    }
}

fn cards(db: &Connection, condition: &str, key: &str) -> rusqlite::Result<Vec<StoredHeldTask>> {
    let mut query = db.prepare(&format!(
        "{HELD_COLUMNS} WHERE {condition} ORDER BY h.rowid"
    ))?;
    let rows = query.query_map([key], read_card)?;
    let mut kept = Vec::new();
    for row in rows {
        kept.extend(usable(row)?);
    }
    Ok(kept)
}

fn card_in(db: &Connection, agent: &str, task: &str) -> rusqlite::Result<Option<StoredHeldTask>> {
    match db
        .query_row(
            &format!("{HELD_COLUMNS} WHERE h.agent = ?1 AND h.task = ?2"),
            params![agent, task],
            read_card,
        )
        .optional()?
    {
        Some(row) => usable(Ok(row)),
        None => Ok(None),
    }
}

/// What a card's first history message says: readable on its own, so an
/// app that does not know held tasks still tells the person.
pub fn held_text(task: &HeldTask) -> String {
    if task.decision_owner.is_some() {
        if task
            .ask
            .as_ref()
            .is_some_and(|ask| !ask.attachments.is_empty())
        {
            return format!(
                "{}\nA task is held. Open its card for details.",
                enclos_protocol::held_task::FILES_UNAVAILABLE
            );
        }
        return "A task is held. Open its card for details.".into();
    }
    // What the agent wrote for the person comes first (ADR 0073).
    if let Some(ask) = task.ask.as_ref().filter(|ask| !ask.settled) {
        return ask.text(&task.title);
    }
    let mut text = format!("Held task: {}\n{}", task.title, task.reason);
    if let Some(assignee) = &task.assignee {
        text.push_str(&format!("\nAssigned to {assignee}."));
    }
    if let Some(error) = &task.last_error {
        text.push_str(&format!("\nLast error: {error}"));
    }
    if !task.resumable {
        // What to do instead, never as a Resume.
        let instead = if task.resume.is_empty() {
            NOT_RESUMABLE
        } else {
            &task.resume
        };
        text.push_str(&format!("\n{instead}"));
    } else if !task.resume.is_empty() {
        text.push_str(&format!("\nResume: {}", task.resume));
    }
    text
}

/// What a card's first message says of a task that cannot be resumed from
/// the app when its runtime says nothing more.
const NOT_RESUMABLE: &str = "This task cannot be resumed from the app.";

/// What the quiet line says when a card leaves `held`.
fn left_text(state: HeldTaskState, title: &str) -> String {
    match state {
        HeldTaskState::Resumed => format!("Resumed from the app: {title}"),
        HeldTaskState::Expired => {
            format!("No longer tracked: {title}. The agent's channel stopped reporting held tasks.")
        }
        _ => format!("No longer held: {title}"),
    }
}

/// Stores a history message of a card and returns it as stored.
fn add_message(
    tx: &Connection,
    conversation: &str,
    task: &HeldTaskId,
    text: &str,
    kind: &str,
) -> rusqlite::Result<Message> {
    let id = new_message_id()?;
    tx.execute(
        "INSERT INTO messages(id, conversation, person, text, kind, at, held_task)
         VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6)",
        params![id, conversation, text, kind, now(), task.as_str()],
    )?;
    tx.query_row(
        &format!("{MESSAGE_COLUMNS} WHERE id = ?1"),
        params![id],
        message_row,
    )
}

/// A new message id: a UUID, as the bridge's own messages have.
fn new_message_id() -> rusqlite::Result<String> {
    crate::ids::new_id().map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
}

/// Moves a card to `state`, one a card leaves `held` for, with its quiet
/// history line.
fn leave(
    tx: &Connection,
    card: &StoredHeldTask,
    state: HeldTaskState,
) -> rusqlite::Result<HeldTaskChange> {
    debug_assert!(matches!(
        state,
        HeldTaskState::Resumed | HeldTaskState::Released | HeldTaskState::Expired
    ));
    let info = &card.info;
    tx.execute(
        "UPDATE held_tasks SET state = ?3, revision = revision + 1, alert_fence = NULL WHERE agent = ?1 AND task = ?2",
        params![info.agent, info.task.as_str(), state_text(state)],
    )?;
    let message = if card.decision_owner.is_none() {
        Some(add_message(
            tx,
            info.conversation.as_str(),
            &info.task,
            &left_text(state, &info.title),
            "status",
        )?)
    } else {
        None
    };
    let card = card_in(tx, &info.agent, info.task.as_str())?
        .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
    Ok(HeldTaskChange {
        card,
        message,
        quiet_fallback: false,
    })
}

fn write_alert_fence(
    tx: &Connection,
    agent: &str,
    task: &str,
    fence: Option<&AlertFence>,
) -> rusqlite::Result<()> {
    let encoded = fence
        .map(serde_json::to_string)
        .transpose()
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    tx.execute(
        "UPDATE held_tasks SET alert_fence=?3 WHERE agent=?1 AND task=?2
         AND alert_fence IS NOT ?3",
        params![agent, task, encoded],
    )?;
    Ok(())
}

impl Store {
    pub fn live_held_attachment_ids(&self) -> rusqlite::Result<std::collections::HashSet<String>> {
        let mut query = self
            .db
            .prepare(&format!("SELECT file.value ->> 'id' {HELD_FILES}"))?;
        query.query_map([], |row| row.get(0))?.collect()
    }

    pub fn held_attachment_size(
        &self,
        id: &str,
        device: &Device,
        person: &str,
    ) -> rusqlite::Result<Option<u64>> {
        let tx = self.db.unchecked_transaction()?;
        let (host, paired) = self.host_device_authority(&device.id)?;
        if host.as_deref() != Some(person)
            || paired.is_none_or(|d| {
                d.person != person
                    || d.noise_key != device.noise_key
                    || d.device_key != device.device_key
            })
        {
            return Ok(None);
        }
        let size: Option<i64> = tx
            .query_row(
                &format!(
                    "SELECT file.value ->> 'size' {HELD_FILES}
             AND file.value ->> 'id' = ?1
             AND h.conditional_answer_revision IS NULL
             AND EXISTS (SELECT 1 FROM conversations c
                JOIN held_decision_recipients r ON r.agent=h.agent AND r.task=h.task
                WHERE c.id=h.conversation AND c.owner=?2 AND r.person=?2)"
                ),
                params![id, person],
                |row| row.get(0),
            )
            .optional()?;
        Ok(size.and_then(|size| u64::try_from(size).ok()))
    }
    pub fn quiet_decisions(&self, device: &str) -> rusqlite::Result<bool> {
        self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM quiet_decision_devices WHERE device=?1)",
            [device],
            |row| row.get(0),
        )
    }

    pub fn set_quiet_decisions(&self, device: &str, enabled: bool) -> rusqlite::Result<()> {
        let query = if enabled {
            "INSERT OR IGNORE INTO quiet_decision_devices(device) VALUES (?1)"
        } else {
            "DELETE FROM quiet_decision_devices WHERE device=?1"
        };
        self.db.execute(query, [device]).map(drop)
    }

    pub fn held_notice_seq(&self, conversation: &str, task: &str) -> rusqlite::Result<Option<i64>> {
        self.db.query_row(
            "SELECT MAX(seq) FROM messages WHERE conversation=?1 AND held_task=?2 AND kind='notify'",
            params![conversation, task],
            |row| row.get(0),
        )
    }

    pub fn claim_hold_reminder(
        &self,
        person: &str,
        agent: &str,
        task: &str,
        episode: &HoldEpisode,
        revision: u64,
        host_now: i64,
    ) -> rusqlite::Result<bool> {
        const RETENTION: i64 = 30 * 24 * 60 * 60;
        let revision = i64::try_from(revision).map_err(|_| rusqlite::Error::InvalidQuery)?;
        if self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM hold_reminder_claims WHERE person=?1 AND agent=?2 AND task=?3 AND episode=?4)",
            params![person, agent, task, episode.id.as_str()],
            |row| row.get::<_, bool>(0),
        )? {
            return Ok(false);
        }
        let tx = rusqlite::Transaction::new_unchecked(
            &self.db,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        // A high-water mark prevents old, pruned episodes from becoming
        // eligible again after a wall-clock rollback or restart.
        if !episode.reminder_eligible
            || !card_in(&tx, agent, task)?.is_some_and(|card| {
                !card.prior_answer_unresolved
                    && card.matches_alert_episode(person, episode)
                    && self
                        .home_of(agent)
                        .is_ok_and(|home| home.as_deref() == Some(card.info.conversation.as_str()))
            })
        {
            return Ok(false);
        }
        let newest = tx
            .query_row(
                "SELECT CAST(value AS INTEGER) FROM settings WHERE name='hold_reminder_clock'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0);
        // Use the host clock here. Different sources can report in any
        // timestamp order, but the retention clock must never go backwards.
        if host_now <= 0 || host_now < newest {
            return Ok(false);
        }
        let cutoff = host_now.saturating_sub(RETENTION);
        if episode.started_at <= cutoff {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO settings (name, value) VALUES ('hold_reminder_clock', ?1)
             ON CONFLICT(name) DO UPDATE SET value=excluded.value",
            [host_now],
        )?;
        tx.execute(
            "DELETE FROM hold_reminder_claims WHERE started_at<=?1",
            [cutoff],
        )?;
        let count = tx.execute(
            "INSERT OR IGNORE INTO hold_reminder_claims(person,agent,task,episode,started_at)
             SELECT ?1,?2,?3,?4,?6 WHERE (SELECT COUNT(*) FROM hold_reminder_claims) < 8192
             AND EXISTS (SELECT 1 FROM settings WHERE name='host_person' AND value=?1)
             AND EXISTS (SELECT 1 FROM held_tasks h JOIN conversations c ON c.id=h.conversation
                 JOIN held_decision_recipients r ON r.agent=h.agent AND r.task=h.task
                 WHERE c.owner=?1 AND r.person=?1 AND h.agent=?2 AND h.task=?3 AND h.revision=?5 AND h.state='held')",
            params![person, agent, task, episode.id.as_str(), revision, episode.started_at],
        )?;
        if count == 0 {
            return Ok(false);
        }
        tx.commit()?;
        Ok(true)
    }
    /// Agent `agent`'s card for `task`.
    pub fn held_task(&self, agent: &str, task: &str) -> rusqlite::Result<Option<StoredHeldTask>> {
        Ok(card_in(&self.db, agent, task)?.filter(|card| card.visible_to(&card.owner)))
    }

    /// The card a history message of conversation `conversation` links to.
    pub fn held_task_in(
        &self,
        conversation: &str,
        task: &str,
    ) -> rusqlite::Result<Option<StoredHeldTask>> {
        match self
            .db
            .query_row(
                &format!("{HELD_COLUMNS} WHERE h.conversation = ?1 AND h.task = ?2"),
                params![conversation, task],
                read_card,
            )
            .optional()?
        {
            Some(row) => Ok(usable(Ok(row))?.filter(|card| card.visible_to(&card.owner))),
            None => Ok(None),
        }
    }

    /// Every card still `held` in `person`'s conversations, oldest first:
    /// what each sync sends, whatever its `since`.
    pub fn held_tasks_for(&self, person: &str) -> rusqlite::Result<Vec<StoredHeldTask>> {
        let mut held = cards(&self.db, "c.owner = ?1 AND h.state = 'held'", person)?;
        held.retain(|card| card.visible_to(person));
        Ok(held)
    }

    /// What each sync sends: every card still `held` in `person`'s
    /// conversations, and every one `answered` and still waiting on its
    /// agent (ADR 0073), so a device that missed an answer's reply learns
    /// it was taken. "Needs you" reads only the held ones.
    pub fn synced_held_tasks_for(&self, person: &str) -> rusqlite::Result<Vec<StoredHeldTask>> {
        let mut held = cards(
            &self.db,
            "c.owner = ?1 AND h.state IN ('held', 'answered')",
            person,
        )?;
        held.retain(|card| card.visible_to(person));
        Ok(held)
    }

    /// Strict fail-closed snapshot of every `held` and `answered` card visible
    /// to the authenticated host `person` on `device`, read in one SQLite
    /// transaction. Unlike [`Self::synced_held_tasks_for`], any unreadable,
    /// unclassifiable, orphan/ambiguous-scope, duplicate, or over-limit row
    /// aborts completeness rather than being silently omitted.
    pub fn complete_held_tasks_for_host(
        &self,
        person: &str,
        device: &Device,
    ) -> rusqlite::Result<CompleteHeldTasksSnapshot> {
        let tx = self.db.unchecked_transaction()?;
        let host: Option<String> = tx
            .query_row(
                "SELECT value FROM settings WHERE name = ?1",
                params![HOST_PERSON],
                |row| row.get(0),
            )
            .optional()?;
        if host.as_deref() != Some(person) {
            return Ok(CompleteHeldTasksSnapshot::NotHost);
        }
        let paired: Option<(String, Vec<u8>, Vec<u8>)> = tx
            .query_row(
                "SELECT person, noise_key, device_key FROM devices WHERE id = ?1",
                params![device.id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        if !paired.is_some_and(|(owner, noise_key, device_key)| {
            owner == person && noise_key == device.noise_key && device_key == device.device_key
        }) {
            return Ok(CompleteHeldTasksSnapshot::NotAuthorized);
        }

        let mut query = tx.prepare(
            "SELECT h.agent, h.conversation, h.body, h.state, h.revision, c.owner, h.task, h.answer, r.person,
                    h.conditional_answer_revision IS NOT NULL, h.alert_fence
             FROM held_tasks h
             LEFT JOIN conversations c ON c.id = h.conversation
             LEFT JOIN held_decision_recipients r ON r.agent=h.agent AND r.task=h.task
             ORDER BY h.rowid",
        )?;
        let mut rows = query.query([])?;
        let mut kept = Vec::new();
        let mut seen = std::collections::HashSet::new();
        while let Some(row) = rows.next()? {
            let owner: Option<String> = row.get(5)?;
            let Some(owner) = owner else {
                return Ok(CompleteHeldTasksSnapshot::Incomplete(
                    "a held task row has no conversation owner".into(),
                ));
            };
            if owner != person {
                continue;
            }
            let state_text: String = row.get(3)?;
            let Some(state) = state_of(&state_text) else {
                return Ok(CompleteHeldTasksSnapshot::Incomplete(format!(
                    "a held task row has unclassifiable state {state_text:?}"
                )));
            };
            if !matches!(state, HeldTaskState::Held | HeldTaskState::Answered) {
                continue;
            }
            let card = match read_card(row)? {
                Ok(card) => card,
                Err(why) => {
                    return Ok(CompleteHeldTasksSnapshot::Incomplete(format!(
                        "an in-scope held task row is unreadable: {why}"
                    )));
                }
            };
            if !matches!(
                card.info.state,
                HeldTaskState::Held | HeldTaskState::Answered
            ) {
                return Ok(CompleteHeldTasksSnapshot::Incomplete(
                    "an in-scope held task row decoded to an out-of-scope state".into(),
                ));
            }
            if !card.visible_to(person) {
                continue;
            }
            if !seen.insert((card.info.agent.clone(), card.info.task.as_str().to_owned())) {
                return Ok(CompleteHeldTasksSnapshot::Incomplete(
                    "duplicate held task key in snapshot".into(),
                ));
            }
            if kept.len() >= enclos_protocol::device::MAX_HELD_TASKS_SYNC_ITEMS {
                return Ok(CompleteHeldTasksSnapshot::Incomplete(
                    "held task snapshot exceeds item limit".into(),
                ));
            }
            kept.push(card);
        }
        Ok(CompleteHeldTasksSnapshot::Complete(kept))
    }

    /// Skip unreadable historical cards just as native card sync does;
    /// actual database failures remain unavailable snapshots.
    pub fn indexed_held_tasks_for(&self, person: &str) -> rusqlite::Result<Vec<StoredHeldTask>> {
        self.held_tasks_for(person)
    }

    #[cfg(test)]
    pub fn report_held_tasks(
        &self,
        agent: &str,
        home: &str,
        tasks: &[HeldTask],
    ) -> rusqlite::Result<Vec<HeldTaskChange>> {
        self.project_held_tasks(agent, home, tasks, false)
    }

    /// Projects the held tasks the runtime reported for `agent`, already
    /// accepted ([`enclos_protocol::held_task::accept`]), into the cards of
    /// `home`, its Home, in one transaction: a task newly held (or held
    /// again) gets a `held` card and its message; a held card whose task
    /// changed is updated with no message; a held card whose task is not
    /// listed is released after a complete report or expired after a truncated
    /// report. A resumed card listed at
    /// the revision it was resumed at is a report read before the resume,
    /// and changes nothing. The changes, for the devices.
    #[cfg(test)]
    pub fn project_held_tasks(
        &self,
        agent: &str,
        home: &str,
        tasks: &[HeldTask],
        truncated: bool,
    ) -> rusqlite::Result<Vec<HeldTaskChange>> {
        self.project_held_report(agent, home, tasks, truncated, None)
    }

    #[cfg(test)]
    pub fn project_held_report(
        &self,
        agent: &str,
        home: &str,
        tasks: &[HeldTask],
        truncated: bool,
        alert: Option<HeldAlertAdmission<'_>>,
    ) -> rusqlite::Result<Vec<HeldTaskChange>> {
        self.project_held_report_with_files(agent, home, tasks, truncated, alert, None)
    }

    pub fn project_held_report_with_files(
        &self,
        agent: &str,
        home: &str,
        tasks: &[HeldTask],
        truncated: bool,
        alert: Option<HeldAlertAdmission<'_>>,
        files: Option<HeldAttachmentAdmission<'_>>,
    ) -> rusqlite::Result<Vec<HeldTaskChange>> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.db,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let mut changes = Vec::new();
        let mut listed = std::collections::HashSet::new();
        let owner = self.host_person()?;
        if let Some(alert) = &alert
            && (alert.person != owner.as_deref()
                || self.home_of(agent)?.as_deref() != Some(home)
                || !self
                    .conversation_of(home)?
                    .is_some_and(|(sandbox, name, home_owner)| {
                        agent.split_once('/') == Some((sandbox.as_str(), name.as_str()))
                            && home_owner == owner.as_deref().unwrap_or("")
                    }))
        {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        for task in tasks {
            listed.insert(task.task.as_str());
            let current = card_in(&tx, agent, task.task.as_str())?;
            let replacing_files = files.as_ref().filter(|files| files.task == &task.task);
            let mut projected = task.clone();
            if let Some(ask) = &mut projected.ask {
                let before = current.as_ref().filter(|card| {
                    card.info.conversation.as_str() == home
                        && owner
                            .as_deref()
                            .is_some_and(|person| card.person_decision(person))
                        && card
                            .alert_fence
                            .as_ref()
                            .zip(alert.as_ref())
                            .is_some_and(|(fence, alert)| fence.source == alert.source)
                        && task.decision_owner == Some(DecisionOwner::Person)
                        && card
                            .episode
                            .as_ref()
                            .zip(task.episode())
                            .is_some_and(|(a, b)| a.id == b.id && a.started_at == b.started_at)
                });
                if let Some(files) = replacing_files {
                    if ask.settled
                        || !before.is_some_and(|card| {
                            card.info.revision == files.card_revision
                                && card.runtime_revision == task.revision
                                && !card.prior_answer_unresolved
                                && matches!(
                                    card.info.state,
                                    HeldTaskState::Held | HeldTaskState::Answered
                                )
                        })
                    {
                        return Err(rusqlite::Error::QueryReturnedNoRows);
                    }
                    let old_body: String = tx.query_row(
                        "SELECT body FROM held_tasks WHERE agent=?1 AND task=?2",
                        params![agent, task.task.as_str()],
                        |row| row.get(0),
                    )?;
                    let old: HeldTask = serde_json::from_str(&old_body)
                        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
                    if old.ask.is_some_and(|old| old.asked == ask.asked) {
                        return Err(rusqlite::Error::QueryReturnedNoRows);
                    }
                } else if !ask.settled
                    && before.is_some_and(|card| card.info.state == HeldTaskState::Held)
                {
                    let old_body: String = tx.query_row(
                        "SELECT body FROM held_tasks WHERE agent=?1 AND task=?2",
                        params![agent, task.task.as_str()],
                        |row| row.get(0),
                    )?;
                    if let Ok(old) = serde_json::from_str::<HeldTask>(&old_body)
                        && let Some(mut old) = old.ask
                    {
                        let attachments = std::mem::take(&mut old.attachments);
                        // The files stay through a plugin adding or taking
                        // away the line saying they cannot be shown.
                        if !old.settled && old.same_question_apart_from_files_warning(ask) {
                            ask.attachments = attachments;
                        }
                    }
                }
            }
            let task = &projected;
            let body = serde_json::to_string(task)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
            let settled = task.ask.as_ref().is_some_and(|ask| ask.settled);
            let exists = current.is_some()
                || tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM held_tasks WHERE agent=?1 AND task=?2)",
                    params![agent, task.task.as_str()],
                    |row| row.get::<_, bool>(0),
                )?;
            let person = owner.as_deref().filter(|_| {
                task.decision_owner == Some(DecisionOwner::Person)
                    && alert.as_ref().is_some_and(|alert| {
                        !alert
                            .invalid_episodes
                            .is_some_and(|invalid| invalid.contains(&task.task))
                    })
            });
            let previous = current.as_ref().filter(|card| {
                card.info.conversation.as_str() == home
                    && person.is_some_and(|person| card.person_decision(person))
            });
            let prior_fence = previous
                .and_then(|card| card.alert_fence.as_ref())
                .filter(|fence| {
                    Some(fence.person.as_str()) == person
                        && alert
                            .as_ref()
                            .is_some_and(|alert| alert.source == fence.source)
                });
            let fresh = !exists
                || previous.zip(prior_fence).zip(alert.as_ref()).is_some_and(
                    |((card, fence), alert)| {
                        card.info.state == HeldTaskState::Released
                            && fence.released
                            && fence.observation == alert.observation
                            && !truncated
                    },
                );
            let reask = replacing_files.is_some()
                || previous.zip(prior_fence).is_some_and(|(card, fence)| {
                    !fence.released
                        && matches!(
                            card.info.state,
                            HeldTaskState::Held | HeldTaskState::Answered
                        )
                        && task.ask.as_ref().is_some_and(|ask| {
                            !ask.settled
                                && !card.info.ask.as_ref().is_some_and(|before| {
                                    before.same_question(&ask.clone().for_device())
                                })
                        })
                });
            let fence = alert.as_ref().zip(person).map(|(alert, person)| {
                let episode = task
                    .episode()
                    .filter(|_| alert.reminders)
                    .map(|episode| (episode.id.clone(), episode.started_at));
                let established = prior_fence.and_then(|fence| fence.episode.as_ref());
                let (episode, reminder_compatible) = if fresh {
                    let is_new_episode = episode
                        .as_ref()
                        .is_some_and(|(id, _)| established.is_none_or(|(before, _)| before != id));
                    // A settled card cannot claim a reminder, but it can
                    // establish a known source episode for later reports.
                    (episode, is_new_episode)
                } else {
                    // Only comparable source evidence can advance a known
                    // lineage. A changed ask alone supplies no such evidence.
                    let compatible = previous
                        .zip(prior_fence)
                        .zip(established.zip(episode.as_ref()))
                        .is_some_and(|((card, fence), (before, next))| {
                            fence.reminder_compatible
                                && !fence.released
                                && card.episode.as_ref().is_some_and(|episode| {
                                    episode.id == before.0 && episode.started_at == before.1
                                })
                                && (before == next
                                    || (before.0 != next.0
                                        && fence.observation == alert.observation
                                        && !truncated))
                        });
                    if compatible {
                        (episode, true)
                    } else {
                        (established.cloned(), false)
                    }
                };
                AlertFence {
                    person: person.to_owned(),
                    observation: alert.observation.to_owned(),
                    source: alert.source.to_owned(),
                    episode,
                    reminder_compatible,
                    released: false,
                }
            });
            let message = match &current {
                // Still held, or answered and waiting on the agent: new
                // details, and a message only when the agent asks (again)
                // or the hold is new (ADR 0073). Compared as read, so a
                // body an earlier build wrote without a field that now
                // reads as its default is no change.
                Some(card)
                    if (matches!(
                        card.info.state,
                        HeldTaskState::Held | HeldTaskState::Answered
                    ) || (card.info.state == HeldTaskState::Expired
                        && card.decision_owner.is_some()))
                        && (card.decision_owner.is_none() || card.recipient == owner) =>
                {
                    let omitted = card.info.state == HeldTaskState::Expired;
                    let (stored, has_answer): (String, bool) = tx.query_row(
                        "SELECT body, answer IS NOT NULL FROM held_tasks WHERE agent = ?1 AND task = ?2",
                        params![agent, task.task.as_str()],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )?;
                    let stored = serde_json::from_str::<HeldTask>(&stored).ok();
                    if !omitted
                        && stored.as_ref() == Some(task)
                        && (task.decision_owner.is_none() || card.recipient == owner)
                    {
                        write_alert_fence(&tx, agent, task.task.as_str(), fence.as_ref())?;
                        continue;
                    }
                    let conversation = card.info.conversation.as_str();
                    let answered =
                        card.info.state == HeldTaskState::Answered || (omitted && has_answer);
                    // The agent asks, and not what the card already asked.
                    let asks_other = |same: fn(&HeldTaskAsk, &HeldTaskAsk) -> bool| {
                        task.ask.as_ref().is_some_and(|ask| {
                            !ask.settled
                                && !stored
                                    .as_ref()
                                    .and_then(|stored| stored.ask.as_ref())
                                    .is_some_and(|before| same(before, ask))
                        })
                    };
                    let asks = asks_other(HeldTaskAsk::same_question);
                    // The line saying its files cannot be shown, added or
                    // taken away, is not a question the person has not
                    // answered (ADR 0094): it does not hold an answered
                    // card again, nor take its answer away. Unless it cut
                    // the text: what was cut may have changed unseen.
                    let asks_anew =
                        asks_other(HeldTaskAsk::same_question_in_full_apart_from_files_warning);
                    let new_hold =
                        stored
                            .as_ref()
                            .is_some_and(|s| match (s.episode(), task.episode()) {
                                (Some(before), Some(now)) => before.id != now.id,
                                (_, None)
                                    if task.decision_owner == Some(DecisionOwner::Unknown) =>
                                {
                                    s.since < task.since
                                }
                                _ if task.decision_owner.is_some() => false,
                                _ => s.since != task.since,
                            });
                    if answered
                        && (asks_anew || new_hold)
                        && (!settled || task.decision_owner.is_none())
                    {
                        tx.execute(
                            "UPDATE held_tasks SET body = ?3, state = 'held', answer = NULL,
                             revision = revision + 1 WHERE agent = ?1 AND task = ?2",
                            params![agent, task.task.as_str(), body],
                        )?;
                        Some(add_message(
                            &tx,
                            conversation,
                            &task.task,
                            &held_text(task),
                            "notify",
                        )?)
                    } else if !answered && settled {
                        tx.execute(
                            "UPDATE held_tasks SET body = ?3, state = 'answered', answer = ?4,
                             revision = revision + 1 WHERE agent = ?1 AND task = ?2",
                            params![agent, task.task.as_str(), body, ANSWERED_IN_CONVERSATION],
                        )?;
                        if task.decision_owner.is_some() {
                            None
                        } else {
                            Some(add_message(
                                &tx,
                                conversation,
                                &task.task,
                                &format!("Answered in the conversation: {}", task.title),
                                "status",
                            )?)
                        }
                    } else {
                        tx.execute(
                            "UPDATE held_tasks SET body = ?3, state = ?4, revision = revision + 1
                             WHERE agent = ?1 AND task = ?2",
                            params![
                                agent,
                                task.task.as_str(),
                                body,
                                if answered { "answered" } else { "held" }
                            ],
                        )?;
                        if asks && !answered {
                            Some(add_message(
                                &tx,
                                conversation,
                                &task.task,
                                &held_text(task),
                                "notify",
                            )?)
                        } else {
                            None
                        }
                    }
                }
                // Read before the resume the runtime confirmed since.
                Some(card)
                    if card.info.state == HeldTaskState::Resumed
                        && card.runtime_revision == task.revision =>
                {
                    continue;
                }
                // Held again after its card left `held`, or first held; a
                // row that no longer reads is written again.
                _ if settled => {
                    // Held anew with the agent saying the person already
                    // answered: the card waits on the agent, and tells no one.
                    tx.execute(
                        "INSERT INTO held_tasks(agent, task, conversation, body, state, revision, answer)
                         VALUES (?1, ?2, ?3, ?4, 'answered', 0, ?5)
                         ON CONFLICT(agent, task) DO UPDATE SET conversation = excluded.conversation,
                         body = excluded.body, state = 'answered', answer = excluded.answer,
                         revision = held_tasks.revision + 1",
                        params![agent, task.task.as_str(), home, body, ANSWERED_IN_CONVERSATION],
                    )?;
                    None
                }
                _ => {
                    tx.execute(
                        "INSERT INTO held_tasks(agent, task, conversation, body, state, revision)
                         VALUES (?1, ?2, ?3, ?4, 'held', 0)
                         ON CONFLICT(agent, task) DO UPDATE SET conversation = excluded.conversation,
                         body = excluded.body, state = 'held', answer = NULL,
                         revision = held_tasks.revision + 1",
                        params![agent, task.task.as_str(), home, body],
                    )?;
                    Some(add_message(
                        &tx,
                        home,
                        &task.task,
                        &held_text(task),
                        "notify",
                    )?)
                }
            };
            if task.decision_owner.is_some() {
                tx.execute(
                    "INSERT INTO held_decision_recipients(agent,task,person) VALUES (?1,?2,?3)
                     ON CONFLICT(agent,task) DO UPDATE SET person=excluded.person",
                    params![agent, task.task.as_str(), owner.as_deref().unwrap_or("")],
                )?;
            }
            write_alert_fence(&tx, agent, task.task.as_str(), fence.as_ref())?;
            let card = card_in(&tx, agent, task.task.as_str())?
                .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
            changes.push(HeldTaskChange {
                quiet_fallback: person.is_some()
                    && alert.as_ref().is_some_and(|alert| !alert.reminders)
                    && (fresh || reask)
                    && !card.prior_answer_unresolved,
                card,
                message,
            });
        }
        let absent = if truncated {
            "h.agent = ?1 AND h.state IN ('held', 'answered')"
        } else {
            "h.agent = ?1 AND (h.state IN ('held', 'answered')
               OR (h.state = 'expired' AND EXISTS (
                   SELECT 1 FROM held_decision_recipients r WHERE r.agent=h.agent AND r.task=h.task
               )))"
        };
        for card in cards(&tx, absent, agent)? {
            if !listed.contains(card.info.task.as_str()) {
                let state = if truncated {
                    HeldTaskState::Expired
                } else {
                    HeldTaskState::Released
                };
                changes.push(leave(&tx, &card, state)?);
                if !truncated
                    && let Some(fence) = &card.alert_fence
                    && !fence.released
                    && alert.as_ref().is_some_and(|alert| {
                        fence.observation == alert.observation && fence.source == alert.source
                    })
                    && owner.as_deref() == Some(&fence.person)
                    && card.person_decision(&fence.person)
                    && card.info.conversation.as_str() == home
                    && matches!(
                        card.info.state,
                        HeldTaskState::Held | HeldTaskState::Answered
                    )
                {
                    let mut release = fence.clone();
                    release.released = true;
                    write_alert_fence(&tx, agent, card.info.task.as_str(), Some(&release))?;
                }
            }
        }
        tx.commit()?;
        Ok(changes)
    }

    /// The runtime confirmed a device's resume of `task`, sent at the
    /// runtime's revision `sent`: its card is `resumed`, with its line. A
    /// card already released by a report that came first is marked resumed
    /// too, since the person's resume is what ran. A card held again at
    /// another revision meanwhile, or already resumed or expired, or none,
    /// changes nothing (`None`).
    pub fn resume_held_task(
        &self,
        agent: &str,
        task: &str,
        sent: &HeldTaskRevision,
    ) -> rusqlite::Result<Option<HeldTaskChange>> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.db,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let Some(card) = card_in(&tx, agent, task)? else {
            return Ok(None);
        };
        let resumable = match card.info.state {
            // An answer taken while the resume was on its way (ADR 0073)
            // does not hide that the person's resume is what ran.
            HeldTaskState::Held | HeldTaskState::Answered => card.runtime_revision == *sent,
            HeldTaskState::Released => true,
            _ => false,
        };
        if !resumable {
            return Ok(None);
        }
        let change = leave(&tx, &card, HeldTaskState::Resumed)?;
        tx.commit()?;
        Ok(Some(change))
    }

    /// `agent`'s channel connected without `held_tasks`: its held cards can
    /// no longer tell, and expire, each with its line.
    pub fn expire_held_tasks(&self, agent: &str) -> rusqlite::Result<Vec<HeldTaskChange>> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.db,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let mut changes = Vec::new();
        for card in cards(
            &tx,
            "h.agent = ?1 AND h.state IN ('held', 'answered')",
            agent,
        )? {
            if card.decision_owner.is_none() {
                changes.push(leave(&tx, &card, HeldTaskState::Expired)?);
            }
        }
        tx.commit()?;
        Ok(changes)
    }

    /// The host's person answered `task`'s card at the card's `revision`
    /// (ADR 0073): it is `answered`, with `answer`, and no history message,
    /// the person's own being the record. Marked before their message is
    /// sent, so the same answer is not taken twice; `None`, changing
    /// nothing, when the card is no longer held at that revision.
    pub fn answer_held_task(
        &self,
        agent: &str,
        task: &str,
        revision: u64,
        answer: &str,
    ) -> rusqlite::Result<Option<HeldTaskChange>> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.db,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let Some(card) = card_in(&tx, agent, task)? else {
            return Ok(None);
        };
        if card.info.state != HeldTaskState::Held || card.info.revision != revision {
            return Ok(None);
        }
        tx.execute(
            "UPDATE held_tasks SET state = 'answered', answer = ?3, revision = revision + 1
             WHERE agent = ?1 AND task = ?2",
            params![agent, task, answer],
        )?;
        let card = card_in(&tx, agent, task)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        tx.commit()?;
        Ok(Some(HeldTaskChange {
            quiet_fallback: false,
            card,
            message: None,
        }))
    }

    /// The person's answer to `task` could not be given to the agent: its
    /// card, still `answered` with that answer, is held again. `None` when
    /// it changed meanwhile.
    pub fn unanswer_held_task(
        &self,
        agent: &str,
        task: &str,
        answer: &str,
    ) -> rusqlite::Result<Option<HeldTaskChange>> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.db,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let changed = tx.execute(
            "UPDATE held_tasks SET state = 'held', answer = NULL, revision = revision + 1
             WHERE agent = ?1 AND task = ?2 AND state = 'answered' AND answer = ?3",
            params![agent, task, answer],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        let card = card_in(&tx, agent, task)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        tx.commit()?;
        Ok(Some(HeldTaskChange {
            quiet_fallback: false,
            card,
            message: None,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "owner@example.com";
    const AGENT: &str = "lab/main";

    fn store() -> (tempfile::TempDir, Store, String) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("app.db")).unwrap();
        store.ensure_home(AGENT, OWNER, true).unwrap();
        (dir, store, home_id(AGENT))
    }

    fn task(id: &str, reason: &str) -> HeldTask {
        HeldTask {
            task: HeldTaskId::new(id).unwrap(),
            title: format!("Task {id}"),
            assignee: None,
            reason: reason.into(),
            last_error: Some("boom".into()),
            since: 1_763_000_000,
            revision: HeldTaskRevision::new("e:1").unwrap(),
            resume: "Runs it again with a fresh retry budget.".into(),
            resumable: true,
            waits_on: WaitsOn::Person,
            decision_owner: None,
            episode: None,
            ask: None,
        }
    }

    fn admission<'a>(
        reminders: bool,
        observation: &'a str,
        source: &'a str,
    ) -> HeldAlertAdmission<'a> {
        HeldAlertAdmission {
            reminders,
            observation,
            source,
            person: Some(OWNER),
            invalid_episodes: None,
        }
    }

    fn decision(id: &str, supported: bool) -> HeldTask {
        let mut held = asked(id, "Approve the draft?", false);
        held.decision_owner = Some(DecisionOwner::Person);
        held.episode = supported.then(|| {
            Ok(HoldEpisode {
                id: HeldTaskRevision::new("source-episode").unwrap(),
                started_at: 1_000,
                reminder_eligible: true,
            })
        });
        held
    }

    #[test]
    fn fallback_fence_handles_both_capability_switches_and_observed_release() {
        for initially_supported in [false, true] {
            let (dir, store, home) = store();
            store.claim_host(OWNER).unwrap();
            let first = decision("held", initially_supported);
            let opposite = decision("held", !initially_supported);
            let project =
                |store: &Store, reports: &[HeldTask], supported, observation, truncated| {
                    store
                        .project_held_report(
                            AGENT,
                            &home,
                            reports,
                            truncated,
                            Some(admission(supported, observation, "same-source")),
                        )
                        .unwrap()
                };
            let claim = |store: &Store, task: &HeldTask| {
                let card = store.held_task(AGENT, "held").unwrap().unwrap();
                store
                    .claim_hold_reminder(
                        OWNER,
                        AGENT,
                        "held",
                        task.episode().unwrap(),
                        card.info.revision,
                        2_000,
                    )
                    .unwrap()
            };
            let changes = project(
                &store,
                std::slice::from_ref(&first),
                initially_supported,
                "first",
                false,
            );
            assert_eq!(changes[0].quiet_fallback, !initially_supported);
            assert_eq!(
                claim(
                    &store,
                    if initially_supported {
                        &first
                    } else {
                        &opposite
                    }
                ),
                initially_supported
            );
            drop(store);
            let store = Store::open(&dir.path().join("app.db")).unwrap();

            // A continuous hold and a release/rehold entirely inside a gap
            // produce the same input here. Switching modes cannot admit it.
            let changes = project(
                &store,
                std::slice::from_ref(&opposite),
                !initially_supported,
                "second",
                false,
            );
            assert!(changes.iter().all(|change| !change.quiet_fallback));
            assert!(!claim(
                &store,
                if initially_supported {
                    &first
                } else {
                    &opposite
                }
            ));

            let mut reask = opposite.clone();
            reask.ask.as_mut().unwrap().decision = "Approve the revised draft?".into();
            let changes = project(&store, &[reask], !initially_supported, "second", false);
            assert_eq!(changes[0].quiet_fallback, initially_supported);
            assert!(!claim(
                &store,
                if initially_supported {
                    &first
                } else {
                    &opposite
                }
            ));

            project(&store, &[], !initially_supported, "truncated", true);
            let changes = project(
                &store,
                std::slice::from_ref(&opposite),
                !initially_supported,
                "third",
                false,
            );
            assert!(changes.iter().all(|change| !change.quiet_fallback));

            project(&store, &[], !initially_supported, "third", false);
            let mut rearmed = opposite;
            if let Some(Ok(episode)) = &mut rearmed.episode {
                episode.id = HeldTaskRevision::new("new-source-episode").unwrap();
            }
            let changes = project(
                &store,
                std::slice::from_ref(&rearmed),
                !initially_supported,
                "third",
                false,
            );
            assert_eq!(changes[0].quiet_fallback, initially_supported);
            if !initially_supported {
                assert!(claim(&store, &rearmed));
            }
        }
    }

    #[test]
    fn fallback_fence_cannot_rearm_after_a_release_in_another_observation_or_source() {
        for (next_observation, next_source) in
            [("after-gap", "original"), ("continuous", "replacement")]
        {
            let (_dir, store, home) = store();
            store.claim_host(OWNER).unwrap();
            let held = decision("held", false);
            let project = |reports: &[HeldTask], observation, source| {
                store
                    .project_held_report(
                        AGENT,
                        &home,
                        reports,
                        false,
                        Some(admission(false, observation, source)),
                    )
                    .unwrap()
            };
            assert!(
                project(std::slice::from_ref(&held), "continuous", "original")[0].quiet_fallback
            );
            assert_eq!(
                project(&[], "continuous", "original")[0].card.info.state,
                HeldTaskState::Released
            );
            let changes = project(&[held], next_observation, next_source);
            assert!(changes[0].message.is_some());
            assert!(!changes[0].quiet_fallback);
        }
    }

    #[test]
    fn fallback_fence_migrates_old_cards_and_fails_closed_for_unreadable_history() {
        let (dir, store, home) = store();
        store.claim_host(OWNER).unwrap();
        let held = decision("held", false);
        store
            .report_held_tasks(AGENT, &home, std::slice::from_ref(&held))
            .unwrap();
        store
            .db
            .execute("ALTER TABLE held_tasks DROP COLUMN alert_fence", [])
            .unwrap();
        drop(store);
        let store = Store::open(&dir.path().join("app.db")).unwrap();
        let project = |task: HeldTask, reminders| {
            store
                .project_held_report(
                    AGENT,
                    &home,
                    &[task],
                    false,
                    Some(admission(reminders, "fresh", "source")),
                )
                .unwrap()
        };
        let supported = decision("held", true);
        let card = project(supported.clone(), true)[0].card.clone();
        let episode = supported.episode().unwrap();
        assert!(
            !store
                .claim_hold_reminder(OWNER, AGENT, "held", episode, card.info.revision, 2_000)
                .unwrap()
        );
        for sql in [
            "UPDATE held_tasks SET alert_fence='invalid json'",
            "UPDATE held_tasks SET body='invalid json'",
            r#"UPDATE held_tasks SET body=replace(body, '"task":"held"', '"task":"other"')"#,
        ] {
            store.db.execute(sql, []).unwrap();
            if sql.contains(" SET body=") {
                assert!(store.held_task(AGENT, "held").unwrap().is_none());
            }
            let changes = project(held.clone(), false);
            assert!(changes.iter().all(|change| !change.quiet_fallback));
            assert!(store.held_task(AGENT, "held").unwrap().is_some());
        }
    }

    #[test]
    fn fallback_fence_projection_and_notice_roll_back_together_on_failed_fence_write() {
        let (dir, store, home) = store();
        store.claim_host(OWNER).unwrap();
        store
            .db
            .execute(
                "CREATE TRIGGER reject_fence BEFORE UPDATE OF alert_fence ON held_tasks
             BEGIN SELECT RAISE(ABORT, 'fence write failed'); END",
                [],
            )
            .unwrap();
        let held = decision("held", false);
        let project = |store: &Store, supported| {
            store.project_held_report(
                AGENT,
                &home,
                std::slice::from_ref(&held),
                false,
                Some(admission(supported, "fresh", "source")),
            )
        };
        assert!(project(&store, false).is_err());
        assert!(store.held_task(AGENT, "held").unwrap().is_none());
        assert_eq!(store.held_notice_seq(&home, "held").unwrap(), None);
        store.db.execute("DROP TRIGGER reject_fence", []).unwrap();

        // Simulate process loss after commit, before any enqueue.
        assert!(project(&store, false).unwrap()[0].quiet_fallback);
        drop(store);
        let store = Store::open(&dir.path().join("app.db")).unwrap();
        let supported = decision("held", true);
        let changes = store
            .project_held_report(
                AGENT,
                &home,
                std::slice::from_ref(&supported),
                false,
                Some(admission(true, "after-restart", "source")),
            )
            .unwrap();
        assert!(
            !store
                .claim_hold_reminder(
                    OWNER,
                    AGENT,
                    "held",
                    supported.episode().unwrap(),
                    changes[0].card.info.revision,
                    2_000
                )
                .unwrap()
        );
    }

    #[test]
    fn fallback_fence_is_revoked_on_host_transfer_and_deleted_on_forget() {
        let (_dir, store, home) = store();
        store.claim_host(OWNER).unwrap();
        let held = decision("held", true);
        let episode = held.episode().unwrap();
        store
            .project_held_report(
                AGENT,
                &home,
                std::slice::from_ref(&held),
                false,
                Some(admission(true, "first", "source")),
            )
            .unwrap();
        assert!(
            !store
                .claim_hold_reminder("guest@example.com", AGENT, "held", episode, 0, 2_000)
                .unwrap()
        );
        assert!(
            store
                .claim_hold_reminder(OWNER, AGENT, "held", episode, 0, 2_000)
                .unwrap()
        );

        store.set_host("guest@example.com").unwrap();
        store.set_host(OWNER).unwrap();
        let card = store.held_task(AGENT, "held").unwrap().unwrap();
        assert!(!card.matches_alert_episode(OWNER, episode));

        store.forget_agent(AGENT, OWNER, "phone").unwrap();
        assert!(store.held_task(AGENT, "held").unwrap().is_none());
        assert!(
            store
                .project_held_report(
                    AGENT,
                    &home,
                    std::slice::from_ref(&held),
                    false,
                    Some(admission(true, "stale", "source"))
                )
                .is_err()
        );
        let next_home = store.claim_home(AGENT).unwrap();
        assert_ne!(home, next_home);
        store.ensure_home(AGENT, OWNER, true).unwrap();
        let changes = store
            .project_held_report(
                AGENT,
                &next_home,
                &[held],
                false,
                Some(admission(true, "recreated", "source")),
            )
            .unwrap();
        let card = &changes[0].card;
        let episode = card.episode.as_ref().unwrap();
        assert!(card.matches_alert_episode(OWNER, episode));
        // Existing claim retention is independent of forgetting the card.
        assert!(
            !store
                .claim_hold_reminder(OWNER, AGENT, "held", episode, card.info.revision, 2_000)
                .unwrap()
        );
    }

    #[test]
    fn release_projection_and_reminder_claim_share_the_card_transaction() {
        let (dir, store, home) = store();
        store.claim_host(OWNER).unwrap();
        let held = decision("held", true);
        let admit = || Some(admission(true, "continuous", "source"));
        let changes = store
            .project_held_report(AGENT, &home, std::slice::from_ref(&held), false, admit())
            .unwrap();
        let revision = changes[0].card.info.revision;
        let episode = held.episode().unwrap();
        let other = Store::open(&dir.path().join("app.db")).unwrap();
        let barrier = std::sync::Barrier::new(2);
        let claimed = std::thread::scope(|scope| {
            let barrier = &barrier;
            let claim = scope.spawn(move || {
                barrier.wait();
                other
                    .claim_hold_reminder(OWNER, AGENT, "held", episode, revision, 2_000)
                    .unwrap()
            });
            barrier.wait();
            let released = store
                .project_held_report(AGENT, &home, &[], false, admit())
                .unwrap();
            assert_eq!(released[0].card.info.state, HeldTaskState::Released);
            claim.join().unwrap()
        });
        let card = store.held_task(AGENT, "held").unwrap().unwrap();
        assert!(!card.matches_alert_episode(OWNER, episode));
        assert!(
            !store
                .claim_hold_reminder(OWNER, AGENT, "held", episode, card.info.revision, 2_000)
                .unwrap()
        );
        let claims: i64 = store
            .db
            .query_row("SELECT COUNT(*) FROM hold_reminder_claims", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(claims, i64::from(claimed));
    }

    #[test]
    fn a_settled_report_can_preserve_a_known_episode_for_a_later_ask() {
        for known in [true, false] {
            let (_dir, store, home) = store();
            store.claim_host(OWNER).unwrap();
            let mut held = decision("held", true);
            let episode = held.episode.take().unwrap().unwrap();
            held.episode = known.then(|| Ok(episode.clone()));
            held.ask.as_mut().unwrap().settled = true;
            let admit = || Some(admission(true, "continuous", "source"));
            let changes = store
                .project_held_report(AGENT, &home, std::slice::from_ref(&held), false, admit())
                .unwrap();
            assert_eq!(changes[0].card.info.state, HeldTaskState::Answered);
            assert!(
                !store
                    .claim_hold_reminder(
                        OWNER,
                        AGENT,
                        "held",
                        &episode,
                        changes[0].card.info.revision,
                        2_000
                    )
                    .unwrap()
            );
            let ask = held.ask.as_mut().unwrap();
            ask.settled = false;
            ask.asked = Some(2);
            held.episode = Some(Ok(episode.clone()));
            let changes = store
                .project_held_report(AGENT, &home, &[held], false, admit())
                .unwrap();
            let card = &changes[0].card;
            assert_eq!(card.info.state, HeldTaskState::Held);
            assert!(!changes[0].quiet_fallback);
            assert_eq!(
                store
                    .claim_hold_reminder(OWNER, AGENT, "held", &episode, card.info.revision, 2_000)
                    .unwrap(),
                known
            );
        }
    }

    #[test]
    fn fallback_fence_reminder_claim_serializes_and_preserves_host_quota() {
        let (dir, store, home) = store();
        store.claim_host(OWNER).unwrap();
        let held = decision("held", true);
        store
            .project_held_report(
                AGENT,
                &home,
                std::slice::from_ref(&held),
                false,
                Some(admission(true, "fresh", "source")),
            )
            .unwrap();

        let path = dir.path().join("app.db");
        let barrier = std::sync::Barrier::new(2);
        let episode = held.episode.unwrap().unwrap();
        std::thread::scope(|scope| {
            let claim = || {
                let store = Store::open(&path).unwrap();
                barrier.wait();
                store
                    .claim_hold_reminder(OWNER, AGENT, "held", &episode, 0, 2_000)
                    .unwrap()
            };
            let first = scope.spawn(claim);
            let second = scope.spawn(claim);
            assert_ne!(first.join().unwrap(), second.join().unwrap());
        });

        store
            .db
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<8191)
             INSERT INTO hold_reminder_claims(person,agent,task,episode,started_at)
             SELECT ?1,?2,CAST(i AS TEXT),'episode',1000 FROM n",
                params![OWNER, AGENT],
            )
            .unwrap();
        let other = "lab/other";
        let other_home = home_id(other);
        store.ensure_home(other, OWNER, true).unwrap();
        store
            .project_held_report(
                other,
                &other_home,
                &[decision("held", true)],
                false,
                Some(admission(true, "fresh", "other-source")),
            )
            .unwrap();
        assert!(
            !store
                .claim_hold_reminder(OWNER, other, "held", &episode, 0, 2_000)
                .unwrap()
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT COUNT(*) FROM hold_reminder_claims", [], |row| row
                    .get::<_, i64>(
                    0
                ))
                .unwrap(),
            8192
        );
    }

    #[test]
    fn reminder_claims_share_host_time_without_rewinding_retention() {
        let (_dir, store, home) = store();
        let other = "lab/other";
        store.claim_host(OWNER).unwrap();
        store.ensure_home(other, OWNER, true).unwrap();
        let mut held = task("held", "Synthetic decision");
        held.decision_owner = Some(DecisionOwner::Person);
        let episode = HoldEpisode {
            id: HeldTaskRevision::new("source-episode").unwrap(),
            started_at: 1_000,
            reminder_eligible: true,
        };
        held.episode = Some(Ok(episode.clone()));
        for (agent, home) in [(AGENT, home), (other, home_id(other))] {
            store
                .project_held_report(
                    agent,
                    &home,
                    std::slice::from_ref(&held),
                    false,
                    Some(admission(true, "current", "fixture")),
                )
                .unwrap();
        }
        let claim = |agent, at| {
            store
                .claim_hold_reminder(OWNER, agent, "held", &episode, 0, at)
                .unwrap()
        };
        assert!(claim(AGENT, 1_910));
        assert!(!claim(AGENT, 1_920));
        assert!(!claim(other, 1_905));
        assert!(claim(other, 1_910));
        let high_water: i64 = store
            .db
            .query_row(
                "SELECT CAST(value AS INTEGER) FROM settings WHERE name='hold_reminder_clock'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(high_water, 1_910);
    }

    #[test]
    fn truncated_projection_expires_omitted_cards_and_can_restore_them() {
        let (_dir, store, home) = store();
        store.claim_host(OWNER).unwrap();
        let decision = |id| {
            let mut held = task(id, "Synthetic decision");
            held.decision_owner = Some(DecisionOwner::Person);
            held
        };
        let old = decision("old");
        let new = decision("new");
        let answered = decision("answered");
        let absent = decision("absent");
        store
            .report_held_tasks(AGENT, &home, std::slice::from_ref(&answered))
            .unwrap();
        store
            .answer_held_task(AGENT, "answered", 0, "Synthetic answer")
            .unwrap();

        store
            .report_held_tasks(AGENT, &home, &[old.clone(), answered.clone(), absent])
            .unwrap();
        let changes = store
            .project_held_tasks(AGENT, &home, &[new], true)
            .unwrap();
        assert!(
            changes
                .iter()
                .any(|change| change.card.info.task.as_str() == "old"
                    && change.card.info.state == HeldTaskState::Expired
                    && change.message.is_none())
        );
        assert_eq!(store.held_tasks_for(OWNER).unwrap().len(), 1);
        let restored = store
            .report_held_tasks(AGENT, &home, &[old, answered])
            .unwrap();
        assert!(restored.iter().all(|change| change.message.is_none()));
        assert!(restored.iter().any(|change| {
            change.card.info.task.as_str() == "absent"
                && change.card.info.state == HeldTaskState::Released
        }));
        assert_eq!(
            store
                .held_task(AGENT, "answered")
                .unwrap()
                .unwrap()
                .info
                .state,
            HeldTaskState::Answered
        );
        assert_eq!(
            store.held_task(AGENT, "old").unwrap().unwrap().info.state,
            HeldTaskState::Held
        );
        assert_eq!(
            store.held_task(AGENT, "new").unwrap().unwrap().info.state,
            HeldTaskState::Released
        );
    }

    #[test]
    fn newer_hold_time_can_restore_an_unknown_card_without_creating_an_episode() {
        let (_dir, store, home) = store();
        store.claim_host(OWNER).unwrap();
        let mut held = asked("held", "Synthetic decision", true);
        held.decision_owner = Some(DecisionOwner::Person);
        store
            .report_held_tasks(AGENT, &home, std::slice::from_ref(&held))
            .unwrap();
        held.ask = None;
        held.decision_owner = Some(DecisionOwner::Unknown);
        store
            .report_held_tasks(AGENT, &home, std::slice::from_ref(&held))
            .unwrap();
        assert!(store.held_tasks_for(OWNER).unwrap().is_empty());
        held.since += 1;
        store.report_held_tasks(AGENT, &home, &[held]).unwrap();
        let card = store.held_tasks_for(OWNER).unwrap().pop().unwrap();
        assert_eq!(card.decision_owner, Some(DecisionOwner::Unknown));
        assert!(card.episode.is_none());
    }

    #[test]
    fn expired_reminder_claims_cannot_reappear_after_a_clock_rollback() {
        let (_dir, store, home) = store();
        store.claim_host(OWNER).unwrap();
        let mut old = task("old", "Synthetic decision");
        old.decision_owner = Some(DecisionOwner::Person);
        let mut new = task("new", "Synthetic decision");
        new.decision_owner = Some(DecisionOwner::Person);
        let old_episode = HoldEpisode {
            id: HeldTaskRevision::new("source-old").unwrap(),
            started_at: 1_000,
            reminder_eligible: true,
        };
        let new_episode = HoldEpisode {
            id: HeldTaskRevision::new("source-new").unwrap(),
            started_at: 1_000 + 31 * 24 * 60 * 60,
            reminder_eligible: true,
        };
        old.episode = Some(Ok(old_episode.clone()));
        new.episode = Some(Ok(new_episode.clone()));
        store
            .project_held_report(
                AGENT,
                &home,
                &[old, new],
                false,
                Some(admission(true, "current", "fixture")),
            )
            .unwrap();
        let claim = |task, episode: &HoldEpisode| {
            store
                .claim_hold_reminder(OWNER, AGENT, task, episode, 0, episode.started_at + 900)
                .unwrap()
        };
        assert!(claim("old", &old_episode));
        assert!(claim("new", &new_episode));
        let count = store
            .db
            .query_row("SELECT COUNT(*) FROM hold_reminder_claims", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap();
        assert_eq!(count, 1);
        assert!(!claim("old", &old_episode));
    }

    #[test]
    fn a_new_hold_stores_a_card_and_a_readable_message_together() {
        let (_dir, store, home) = store();
        let changes = store
            .report_held_tasks(AGENT, &home, &[task("t1", "Needs a decision")])
            .unwrap();
        assert_eq!(changes.len(), 1);
        let change = &changes[0];
        assert_eq!(change.card.info.state, HeldTaskState::Held);
        assert_eq!(change.card.info.revision, 0);
        assert_eq!(change.card.owner, OWNER);
        assert_eq!(change.card.runtime_revision.as_str(), "e:1");
        let message = change.message.as_ref().unwrap();
        assert_eq!(message.kind, "notify");
        assert_eq!(message.from, From::Agent);
        assert_eq!(message.held_task.as_ref().unwrap().as_str(), "t1");
        assert_eq!(
            message.text,
            "Held task: Task t1\nNeeds a decision\nLast error: boom\nResume: Runs it again with a fresh retry budget."
        );
        // The message is in the Home's history, linked to its card.
        let history = store.since(OWNER, 0).unwrap();
        assert_eq!(history.last().unwrap().held_task, message.held_task);
        assert_eq!(store.held_tasks_for(OWNER).unwrap().len(), 1);
        assert!(
            store
                .held_tasks_for("guest@example.com")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .held_task_in(&home, "t1")
                .unwrap()
                .unwrap()
                .info
                .task
                .as_str(),
            "t1"
        );
    }

    fn asked(id: &str, decision: &str, settled: bool) -> HeldTask {
        HeldTask {
            ask: Some(HeldTaskAsk {
                decision: decision.into(),
                blocked: "Both coding runs are used up.".into(),
                choices: vec!["Allow one fix".into(), "Keep paused".into()],
                recommended: Some(0),
                settled,
                asked: Some(1),
                attachments: vec![],
            }),
            ..task(id, "r")
        }
    }

    /// ADR 0073: the agent's ask tells the person once; their answer makes
    /// the card wait on the agent until it asks again or the task is held anew.
    #[test]
    fn an_ask_tells_the_person_once_and_an_answer_waits_on_the_agent() {
        let (_dir, store, home) = store();
        store
            .report_held_tasks(AGENT, &home, &[task("t1", "r")])
            .unwrap();
        // The agent hands the hold to the person: updated, and a notify.
        let changes = store
            .report_held_tasks(AGENT, &home, &[asked("t1", "Allow one more hour?", false)])
            .unwrap();
        let message = changes[0].message.as_ref().unwrap();
        assert_eq!(message.kind, "notify");
        assert_eq!(
            message.text,
            "Allow one more hour?\nBoth coding runs are used up.\n1. Allow one fix (recommended)\n2. Keep paused\nHeld task: Task t1"
        );
        let card = &changes[0].card.info;
        assert_eq!(card.ask.as_ref().unwrap().choices.len(), 2);
        assert_eq!(card.revision, 1);
        // The same again changes nothing.
        assert!(
            store
                .report_held_tasks(AGENT, &home, &[asked("t1", "Allow one more hour?", false)])
                .unwrap()
                .is_empty()
        );

        // Answered at another revision: nothing; at its own: answered, quietly.
        assert!(
            store
                .answer_held_task(AGENT, "t1", 0, "Allow one fix")
                .unwrap()
                .is_none()
        );
        let before = store.newest_seq().unwrap();
        let answered = store
            .answer_held_task(AGENT, "t1", 1, "Allow one fix")
            .unwrap()
            .unwrap();
        assert!(answered.message.is_none());
        assert_eq!(answered.card.info.state, HeldTaskState::Answered);
        assert_eq!(answered.card.info.answer.as_deref(), Some("Allow one fix"));
        assert_eq!(store.newest_seq().unwrap(), before);
        // Taken once: the same answer again changes nothing.
        assert!(
            store
                .answer_held_task(AGENT, "t1", 2, "Allow one fix")
                .unwrap()
                .is_none()
        );
        // An answered card is out of "Needs you", and still in every sync.
        assert!(store.held_tasks_for(OWNER).unwrap().is_empty());
        let synced = store.synced_held_tasks_for(OWNER).unwrap();
        assert_eq!(synced.len(), 1);
        assert_eq!(synced[0].info.state, HeldTaskState::Answered);

        // The agent saying the person answered changes no state, and tells no one.
        let changes = store
            .report_held_tasks(AGENT, &home, &[asked("t1", "Allow one more hour?", true)])
            .unwrap();
        assert_eq!(changes[0].card.info.state, HeldTaskState::Answered);
        assert!(changes[0].message.is_none());
        // A device never reads `settled`.
        assert!(!changes[0].card.info.ask.as_ref().unwrap().settled);

        // The agent asks again: held, with a new notify.
        let changes = store
            .report_held_tasks(AGENT, &home, &[asked("t1", "Keep it paused?", false)])
            .unwrap();
        assert_eq!(changes[0].card.info.state, HeldTaskState::Held);
        assert_eq!(changes[0].card.info.answer, None);
        assert!(
            changes[0]
                .message
                .as_ref()
                .unwrap()
                .text
                .starts_with("Keep it paused?")
        );

        // Answered, then no longer listed: released, as a held card is.
        let revision = changes[0].card.info.revision;
        store
            .answer_held_task(AGENT, "t1", revision, "Keep paused")
            .unwrap()
            .unwrap();
        let changes = store.report_held_tasks(AGENT, &home, &[]).unwrap();
        assert_eq!(changes[0].card.info.state, HeldTaskState::Released);
        assert_eq!(changes[0].card.info.answer, None);
    }

    /// The same words asked again (a new `asked`) after an answer ask the
    /// person again; the same list sent again does not.
    #[test]
    fn the_same_question_asked_again_after_an_answer_asks_the_person_again() {
        let (_dir, store, home) = store();
        store
            .report_held_tasks(AGENT, &home, &[asked("t1", "Allow?", false)])
            .unwrap();
        store
            .answer_held_task(AGENT, "t1", 0, "Allow one fix")
            .unwrap()
            .unwrap();
        assert!(
            store
                .report_held_tasks(AGENT, &home, &[asked("t1", "Allow?", false)])
                .unwrap()
                .is_empty()
        );
        let first = asked("t1", "Allow?", false);
        let again = HeldTask {
            ask: Some(HeldTaskAsk {
                asked: Some(2),
                attachments: vec![],
                ..first.ask.clone().unwrap()
            }),
            ..first
        };
        let changes = store.report_held_tasks(AGENT, &home, &[again]).unwrap();
        assert_eq!(changes[0].card.info.state, HeldTaskState::Held);
        assert_eq!(changes[0].message.as_ref().unwrap().kind, "notify");
        // A device reads neither `asked` nor `settled`.
        assert_eq!(changes[0].card.info.ask.as_ref().unwrap().asked, None);
    }

    /// ADR 0094: the line saying a question's files cannot be shown, added
    /// or taken away, is the same question to an answered card: it stays
    /// answered, with its answer, and tells no one. Another question, the
    /// same words asked anew, or a new hold still asks the person again.
    #[test]
    fn the_files_warning_alone_does_not_reopen_an_answered_question() {
        use enclos_protocol::held_task::FILES_UNAVAILABLE;

        let (_dir, store, home) = store();
        let plain = asked("t1", "Allow?", false);
        let with = |blocked: String, asked: i64| HeldTask {
            ask: Some(HeldTaskAsk {
                blocked,
                asked: Some(asked),
                ..plain.ask.clone().unwrap()
            }),
            ..plain.clone()
        };
        let blocked = plain.ask.as_ref().unwrap().blocked.clone();
        let warned = with(format!("{FILES_UNAVAILABLE}\n{blocked}"), 1);
        store
            .report_held_tasks(AGENT, &home, std::slice::from_ref(&plain))
            .unwrap();
        let answered = store
            .answer_held_task(AGENT, "t1", 0, "Allow one fix")
            .unwrap()
            .unwrap();
        assert_eq!(answered.card.info.revision, 1);
        let seq = store.newest_seq().unwrap();

        // Added, then taken away: answered at each, the answer kept, the
        // card updated once each way, and no message.
        for (step, report) in [(2, &warned), (3, &plain)] {
            let changes = store
                .report_held_tasks(AGENT, &home, std::slice::from_ref(report))
                .unwrap();
            assert_eq!(changes.len(), 1);
            let card = &changes[0].card.info;
            assert_eq!(card.state, HeldTaskState::Answered, "step {step}");
            assert_eq!(card.answer.as_deref(), Some("Allow one fix"));
            assert_eq!(card.revision, step);
            assert_eq!(
                card.ask.as_ref().unwrap().blocked,
                report.ask.as_ref().unwrap().blocked
            );
            assert!(changes[0].message.is_none());
            assert_eq!(store.newest_seq().unwrap(), seq);
            // Not taken again at the revision the person answered, nor now.
            for revision in [0, 1, step] {
                assert!(
                    store
                        .answer_held_task(AGENT, "t1", revision, "Keep paused")
                        .unwrap()
                        .is_none()
                );
            }
        }
        assert!(store.held_tasks_for(OWNER).unwrap().is_empty());

        // The same words asked anew, with the line: held, the answer gone.
        let changes = store
            .report_held_tasks(
                AGENT,
                &home,
                &[with(format!("{FILES_UNAVAILABLE}\n{blocked}"), 2)],
            )
            .unwrap();
        assert_eq!(changes[0].card.info.state, HeldTaskState::Held);
        assert_eq!(changes[0].card.info.answer, None);
        assert_eq!(changes[0].message.as_ref().unwrap().kind, "notify");

        // Another question, line or not: held again.
        let revision = changes[0].card.info.revision;
        store
            .answer_held_task(AGENT, "t1", revision, "Allow one fix")
            .unwrap()
            .unwrap();
        let changes = store
            .report_held_tasks(
                AGENT,
                &home,
                &[with(format!("{FILES_UNAVAILABLE}\nSomething else."), 2)],
            )
            .unwrap();
        assert_eq!(changes[0].card.info.state, HeldTaskState::Held);
        assert_eq!(changes[0].card.info.answer, None);
        assert_eq!(changes[0].message.as_ref().unwrap().kind, "notify");

        // A new hold of the same question, with the line: held again.
        let revision = changes[0].card.info.revision;
        store
            .answer_held_task(AGENT, "t1", revision, "Allow one fix")
            .unwrap()
            .unwrap();
        let anew = HeldTask {
            since: plain.since + 60,
            ..with(format!("{FILES_UNAVAILABLE}\nSomething else."), 2)
        };
        let changes = store.report_held_tasks(AGENT, &home, &[anew]).unwrap();
        assert_eq!(changes[0].card.info.state, HeldTaskState::Held);
        assert_eq!(changes[0].card.info.answer, None);
        assert_eq!(changes[0].message.as_ref().unwrap().kind, "notify");
    }

    /// `blocked` as the Hermes plugin keeps it (`asks.validate`), and as it
    /// sends it when the bridge may not show its files (`asks._legacy_ask`),
    /// both from the plugin's own code.
    fn hermes_blocked(blocked: &str) -> (String, String) {
        const SCRIPT: &str = "import json, sys\n\
            sys.path.insert(0, sys.argv[1])\n\
            from enclos import asks\n\
            _, ask = asks.validate({'task': 't1', 'decision': 'Allow?', 'blocked': sys.argv[2]})\n\
            print(json.dumps([ask['blocked'], asks._legacy_ask(ask)['blocked']]))\n";
        let out = std::process::Command::new("python3")
            .args(["-I", "-B", "-c", SCRIPT])
            .arg(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("channels/hermes"))
            .arg(blocked)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        serde_json::from_str(stdout.lines().last().unwrap()).unwrap()
    }

    /// The task `plain` asking with `blocked`, as the bridge reads it from a
    /// plugin.
    fn asking_with(plain: &HeldTask, blocked: &str) -> HeldTask {
        HeldTask {
            ask: Some(
                HeldTaskAsk {
                    blocked: blocked.into(),
                    ..plain.ask.clone().unwrap()
                }
                .normalized()
                .unwrap(),
            ),
            ..plain.clone()
        }
    }

    /// enclos#547: a `blocked` that already holds the files warning line,
    /// warned by the Hermes plugin, is the question the person answered: the
    /// card stays answered with its answer, and tells no one, whether the
    /// line is sent or taken away.
    #[test]
    fn a_question_holding_the_files_warning_line_stays_answered_when_hermes_warns_it() {
        use enclos_protocol::held_task::{FILES_UNAVAILABLE, MAX_BLOCKED_CHARS};

        let head = format!("The backup stopped twice.\n{FILES_UNAVAILABLE}\n");
        let body = format!(
            "{head}{}",
            "x".repeat(MAX_BLOCKED_CHARS - head.chars().count())
        );
        let (kept, warned) = hermes_blocked(&body);
        assert_eq!(kept, body, "a valid question for the plugin");
        let (_dir, store, home) = store();
        let plain = asked("t1", "Allow?", false);
        store
            .report_held_tasks(AGENT, &home, &[asking_with(&plain, &kept)])
            .unwrap();
        let answered = store
            .answer_held_task(AGENT, "t1", 0, "Allow one fix")
            .unwrap()
            .unwrap();
        let shown = answered.card.info.ask.clone().unwrap().blocked;
        let seq = store.newest_seq().unwrap();
        for (step, blocked) in [("warned", &warned), ("restored", &kept), ("again", &warned)] {
            store
                .report_held_tasks(AGENT, &home, &[asking_with(&plain, blocked)])
                .unwrap();
            let card = store.held_task(AGENT, "t1").unwrap().unwrap().info;
            assert_eq!(card.state, HeldTaskState::Answered, "after {step}");
            assert_eq!(
                card.answer.as_deref(),
                Some("Allow one fix"),
                "after {step}"
            );
            assert_eq!(card.ask.unwrap().blocked, shown, "after {step}");
            assert_eq!(store.newest_seq().unwrap(), seq, "no message after {step}");
        }
        assert!(store.held_tasks_for(OWNER).unwrap().is_empty());
    }

    /// enclos#547: the files warning cuts a long `blocked` short, and what
    /// it cuts cannot be read from the warned text. Asked at the same time,
    /// with the same decision and choices, in the same hold: the warning
    /// taken away from a text whose end changed asks the person again, and
    /// so does a warning cutting the text the person answered, or taken
    /// away to show what they did not read.
    #[test]
    fn a_files_warning_that_cuts_the_question_does_not_keep_its_answer() {
        use enclos_protocol::held_task::MAX_BLOCKED_CHARS;

        let ending = |end: &str| {
            format!(
                "{} {end}",
                "w".repeat(MAX_BLOCKED_CHARS - 1 - end.chars().count())
            )
        };
        let (paused, warned) = hermes_blocked(&ending("Keep paused."));
        let (resume, resume_warned) = hermes_blocked(&ending("Resume."));
        assert_eq!(warned, resume_warned, "the cut hides the change");
        let (_dir, store, home) = store();
        let plain = asked("t1", "Allow?", false);
        let held_again = |blocked: &str, step: &str| {
            let card = store.held_task(AGENT, "t1").unwrap().unwrap().info;
            let seq = store.newest_seq().unwrap();
            let changes = store
                .report_held_tasks(AGENT, &home, &[asking_with(&plain, blocked)])
                .unwrap();
            assert_eq!(changes.len(), 1, "{step}");
            let now = &changes[0].card.info;
            assert_eq!(now.state, HeldTaskState::Held, "{step}");
            assert_eq!(now.answer, None, "{step}");
            assert_eq!(now.revision, card.revision + 1, "{step}");
            assert_eq!(now.ask.as_ref().unwrap().blocked, blocked, "{step}");
            assert_eq!(
                changes[0].message.as_ref().map(|m| m.kind.as_str()),
                Some("notify"),
                "{step}"
            );
            assert!(store.newest_seq().unwrap() > seq, "{step}");
            store
                .answer_held_task(AGENT, "t1", now.revision, "Keep paused")
                .unwrap()
                .unwrap();
        };

        store
            .report_held_tasks(AGENT, &home, &[asking_with(&plain, &warned)])
            .unwrap();
        store
            .answer_held_task(AGENT, "t1", 0, "Keep paused")
            .unwrap()
            .unwrap();
        // Answered as warned; then the line taken away from a text whose
        // end, cut before, changed.
        held_again(&resume, "warning taken away, end changed");
        // Answered in full; the warning cuts what the person read.
        held_again(&warned, "warning cuts the answered text");
        // Answered as warned; the line taken away shows what was cut.
        held_again(&paused, "warning taken away, end shown");
    }

    #[test]
    fn a_settled_ask_answers_a_held_card_and_a_new_hold_asks_again() {
        let (_dir, store, home) = store();
        store
            .report_held_tasks(AGENT, &home, &[asked("t1", "Allow?", false)])
            .unwrap();
        let changes = store
            .report_held_tasks(AGENT, &home, &[asked("t1", "Allow?", true)])
            .unwrap();
        assert_eq!(changes[0].card.info.state, HeldTaskState::Answered);
        assert_eq!(
            changes[0].card.info.answer.as_deref(),
            Some(ANSWERED_IN_CONVERSATION)
        );
        let line = changes[0].message.as_ref().unwrap();
        assert_eq!(line.kind, "status");
        assert_eq!(line.text, "Answered in the conversation: Task t1");

        // The same task held anew (another `since`): held again, with its message.
        let anew = HeldTask {
            since: 1_763_000_500,
            ..task("t1", "Blocked again")
        };
        let changes = store.report_held_tasks(AGENT, &home, &[anew]).unwrap();
        assert_eq!(changes[0].card.info.state, HeldTaskState::Held);
        assert_eq!(changes[0].message.as_ref().unwrap().kind, "notify");

        // A task first seen already settled waits on the agent and tells no one.
        let changes = store
            .report_held_tasks(AGENT, &home, &[asked("t2", "Allow?", true)])
            .unwrap();
        let t2 = changes
            .iter()
            .find(|c| c.card.info.task.as_str() == "t2")
            .unwrap();
        assert_eq!(t2.card.info.state, HeldTaskState::Answered);
        assert!(t2.message.is_none());
    }

    #[test]
    fn an_answer_not_given_holds_the_card_again_and_expiry_ends_answered_ones() {
        let (_dir, store, home) = store();
        store
            .report_held_tasks(AGENT, &home, &[asked("t1", "Allow?", false)])
            .unwrap();
        store
            .answer_held_task(AGENT, "t1", 0, "Allow one fix")
            .unwrap()
            .unwrap();
        // Another answer's text changes nothing.
        assert!(
            store
                .unanswer_held_task(AGENT, "t1", "Keep paused")
                .unwrap()
                .is_none()
        );
        let again = store
            .unanswer_held_task(AGENT, "t1", "Allow one fix")
            .unwrap()
            .unwrap();
        assert_eq!(again.card.info.state, HeldTaskState::Held);
        assert_eq!(again.card.info.answer, None);
        store
            .answer_held_task(AGENT, "t1", again.card.info.revision, "Allow one fix")
            .unwrap()
            .unwrap();
        let expired = store.expire_held_tasks(AGENT).unwrap();
        assert_eq!(expired[0].card.info.state, HeldTaskState::Expired);
    }

    #[test]
    fn the_same_report_again_changes_nothing_and_new_details_add_no_message() {
        let (_dir, store, home) = store();
        store
            .report_held_tasks(AGENT, &home, &[task("t1", "first")])
            .unwrap();
        let before = store.newest_seq().unwrap();
        assert!(
            store
                .report_held_tasks(AGENT, &home, &[task("t1", "first")])
                .unwrap()
                .is_empty()
        );
        let changes = store
            .report_held_tasks(AGENT, &home, &[task("t1", "second")])
            .unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].card.info.reason, "second");
        assert_eq!(changes[0].card.info.revision, 1);
        assert!(changes[0].message.is_none());
        assert_eq!(store.newest_seq().unwrap(), before);
    }

    /// Only whether it can be resumed changes: the card is updated once
    /// each way, with no new history, and stays as it was through a reopen.
    #[test]
    fn a_change_of_resumable_alone_updates_the_card_once_each_way() {
        let (dir, store, home) = store();
        store
            .report_held_tasks(AGENT, &home, &[task("t1", "r")])
            .unwrap();
        let before = store.newest_seq().unwrap();
        let not_here = HeldTask {
            resumable: false,
            ..task("t1", "r")
        };
        let changes = store
            .report_held_tasks(AGENT, &home, std::slice::from_ref(&not_here))
            .unwrap();
        assert_eq!(changes.len(), 1);
        assert!(!changes[0].card.info.resumable);
        assert_eq!(changes[0].card.info.state, HeldTaskState::Held);
        assert_eq!(changes[0].card.info.revision, 1);
        assert_eq!(changes[0].card.runtime_revision.as_str(), "e:1");
        assert!(changes[0].message.is_none());
        // The same report again changes nothing.
        assert!(
            store
                .report_held_tasks(AGENT, &home, std::slice::from_ref(&not_here))
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.newest_seq().unwrap(), before);
        // As stored.
        drop(store);
        let store = Store::open(&dir.path().join("app.db")).unwrap();
        let card = store.held_task(AGENT, "t1").unwrap().unwrap();
        assert!(!card.info.resumable);
        assert_eq!(card.info.revision, 1);
        assert!(!store.held_tasks_for(OWNER).unwrap()[0].info.resumable);
        // And back.
        let changes = store
            .report_held_tasks(AGENT, &home, &[task("t1", "r")])
            .unwrap();
        assert_eq!(changes.len(), 1);
        assert!(changes[0].card.info.resumable);
        assert_eq!(changes[0].card.info.revision, 2);
        assert!(changes[0].message.is_none());
        assert_eq!(store.newest_seq().unwrap(), before);
    }

    /// Only who the hold waits on changes: the card is updated once each way,
    /// with no new history, and stays as it was through a reopen.
    #[test]
    fn a_change_of_waits_on_alone_updates_the_card_once_each_way() {
        let (dir, store, home) = store();
        let team = HeldTask {
            waits_on: WaitsOn::Team,
            ..task("t1", "r")
        };
        store
            .report_held_tasks(AGENT, &home, std::slice::from_ref(&team))
            .unwrap();
        let before = store.newest_seq().unwrap();
        // Team -> person.
        let changes = store
            .report_held_tasks(AGENT, &home, &[task("t1", "r")])
            .unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].card.waits_on, WaitsOn::Person);
        assert_eq!(changes[0].card.info.state, HeldTaskState::Held);
        assert_eq!(changes[0].card.info.revision, 1);
        assert_eq!(changes[0].card.runtime_revision.as_str(), "e:1");
        assert!(changes[0].message.is_none());
        // The same report again changes nothing.
        assert!(
            store
                .report_held_tasks(AGENT, &home, &[task("t1", "r")])
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.newest_seq().unwrap(), before);
        // As stored across a reopen.
        drop(store);
        let store = Store::open(&dir.path().join("app.db")).unwrap();
        let card = store.held_task(AGENT, "t1").unwrap().unwrap();
        assert_eq!(card.waits_on, WaitsOn::Person);
        assert_eq!(card.info.revision, 1);
        assert_eq!(
            store.held_tasks_for(OWNER).unwrap()[0].waits_on,
            WaitsOn::Person
        );
        // And back to team.
        let changes = store
            .report_held_tasks(AGENT, &home, std::slice::from_ref(&team))
            .unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].card.waits_on, WaitsOn::Team);
        assert_eq!(changes[0].card.info.revision, 2);
        assert!(changes[0].message.is_none());
        assert_eq!(store.newest_seq().unwrap(), before);
        // The same team report again changes nothing.
        assert!(
            store
                .report_held_tasks(AGENT, &home, std::slice::from_ref(&team))
                .unwrap()
                .is_empty()
        );
    }

    /// A card an earlier bridge stored has no `waits_on`: it reads as
    /// `Person`, and the same task reported again is no change.
    #[test]
    fn a_card_stored_without_waits_on_reads_as_person_and_does_not_change() {
        let (dir, store, home) = store();
        store
            .report_held_tasks(AGENT, &home, &[task("t1", "r")])
            .unwrap();
        let body: String = store
            .db
            .query_row("SELECT body FROM held_tasks WHERE task = 't1'", [], |row| {
                row.get(0)
            })
            .unwrap();
        let mut older: serde_json::Value = serde_json::from_str(&body).unwrap();
        older.as_object_mut().unwrap().remove("waits_on");
        store
            .db
            .execute(
                "UPDATE held_tasks SET body = ?1 WHERE task = 't1'",
                params![older.to_string()],
            )
            .unwrap();
        let card = store.held_task(AGENT, "t1").unwrap().unwrap();
        assert_eq!(card.waits_on, WaitsOn::Person);
        assert_eq!(card.info.revision, 0);
        drop(store);
        let store = Store::open(&dir.path().join("app.db")).unwrap();
        let body: String = store
            .db
            .query_row("SELECT body FROM held_tasks WHERE task = 't1'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert!(!body.contains("waits_on"), "{body}");
        let card = store.held_task(AGENT, "t1").unwrap().unwrap();
        assert_eq!(
            (card.waits_on, card.info.revision, card.info.state),
            (WaitsOn::Person, 0, HeldTaskState::Held)
        );
        let seq = store.newest_seq().unwrap();
        assert!(
            store
                .report_held_tasks(AGENT, &home, &[task("t1", "r")])
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.newest_seq().unwrap(), seq);
    }

    /// A card an earlier bridge stored has no `resumable`: it reads as
    /// true, and the same task reported again is no change.
    #[test]
    fn a_card_stored_without_resumable_reads_as_resumable_and_does_not_change() {
        let (dir, store, home) = store();
        store
            .report_held_tasks(AGENT, &home, &[task("t1", "r")])
            .unwrap();
        let body: String = store
            .db
            .query_row("SELECT body FROM held_tasks WHERE task = 't1'", [], |row| {
                row.get(0)
            })
            .unwrap();
        let mut older: serde_json::Value = serde_json::from_str(&body).unwrap();
        older.as_object_mut().unwrap().remove("resumable");
        store
            .db
            .execute(
                "UPDATE held_tasks SET body = ?1 WHERE task = 't1'",
                params![older.to_string()],
            )
            .unwrap();
        let card = store.held_task(AGENT, "t1").unwrap().unwrap();
        assert!(card.info.resumable);
        assert_eq!(card.info.revision, 0);
        // Read again by a bridge that opens the database afresh, as after
        // an upgrade: the body on disk still has no `resumable`.
        drop(store);
        let store = Store::open(&dir.path().join("app.db")).unwrap();
        let body: String = store
            .db
            .query_row("SELECT body FROM held_tasks WHERE task = 't1'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert!(!body.contains("resumable"), "{body}");
        let card = store.held_task(AGENT, "t1").unwrap().unwrap();
        assert_eq!(
            (card.info.resumable, card.info.revision, card.info.state),
            (true, 0, HeldTaskState::Held)
        );
        assert!(store.held_tasks_for(OWNER).unwrap()[0].info.resumable);
        let seq = store.newest_seq().unwrap();
        assert!(
            store
                .report_held_tasks(AGENT, &home, &[task("t1", "r")])
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.newest_seq().unwrap(), seq);
        assert_eq!(
            store.held_task(AGENT, "t1").unwrap().unwrap().info.revision,
            0
        );
    }

    /// A task that cannot be resumed from the app says what to do instead,
    /// not as a Resume.
    #[test]
    fn a_task_not_resumable_here_is_introduced_without_a_resume() {
        let (_dir, store, home) = store();
        let changes = store
            .report_held_tasks(
                AGENT,
                &home,
                &[
                    HeldTask {
                        resumable: false,
                        resume: "Decide on the agent's task board.".into(),
                        ..task("t1", "Blocked again")
                    },
                    HeldTask {
                        resumable: false,
                        resume: String::new(),
                        ..task("t2", "Blocked again")
                    },
                ],
            )
            .unwrap();
        let texts: Vec<_> = changes
            .iter()
            .map(|change| change.message.as_ref().unwrap().text.as_str())
            .collect();
        assert_eq!(
            texts,
            [
                "Held task: Task t1\nBlocked again\nLast error: boom\nDecide on the agent's task board.",
                "Held task: Task t2\nBlocked again\nLast error: boom\nThis task cannot be resumed from the app.",
            ]
        );
        assert!(changes.iter().all(|change| !change.card.info.resumable));
    }

    #[test]
    fn a_task_left_out_is_released_and_one_held_again_reopens_its_card() {
        let (_dir, store, home) = store();
        store
            .report_held_tasks(AGENT, &home, &[task("t1", "r"), task("t2", "r")])
            .unwrap();
        let changes = store
            .report_held_tasks(AGENT, &home, &[task("t2", "r")])
            .unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].card.info.task.as_str(), "t1");
        assert_eq!(changes[0].card.info.state, HeldTaskState::Released);
        let line = changes[0].message.as_ref().unwrap();
        assert_eq!(line.kind, "status");
        assert_eq!(line.text, "No longer held: Task t1");
        assert_eq!(store.held_tasks_for(OWNER).unwrap().len(), 1);
        // Held again: the same card, back to held, with a new message.
        let changes = store
            .report_held_tasks(AGENT, &home, &[task("t1", "again"), task("t2", "r")])
            .unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].card.info.state, HeldTaskState::Held);
        assert_eq!(changes[0].card.info.revision, 2);
        assert_eq!(changes[0].message.as_ref().unwrap().kind, "notify");
        // An empty report releases every held card.
        let changes = store.report_held_tasks(AGENT, &home, &[]).unwrap();
        assert_eq!(changes.len(), 2);
        assert!(store.held_tasks_for(OWNER).unwrap().is_empty());
    }

    #[test]
    fn a_report_names_only_its_own_agents_cards() {
        let (_dir, store, home) = store();
        store.ensure_home("lab/other", OWNER, true).unwrap();
        store
            .report_held_tasks("lab/other", &home_id("lab/other"), &[task("t1", "r")])
            .unwrap();
        // Another agent's empty report leaves this card alone, and the same
        // task id is a different card per agent.
        assert!(
            store
                .report_held_tasks(AGENT, &home, &[])
                .unwrap()
                .is_empty()
        );
        let changes = store
            .report_held_tasks(AGENT, &home, &[task("t1", "r")])
            .unwrap();
        assert_eq!(changes[0].card.info.agent, AGENT);
        assert_eq!(store.held_tasks_for(OWNER).unwrap().len(), 2);
    }

    #[test]
    fn a_resume_marks_the_card_once_and_expiry_ends_the_held_ones() {
        let (_dir, store, home) = store();
        store
            .report_held_tasks(AGENT, &home, &[task("t1", "r"), task("t2", "r")])
            .unwrap();
        let change = store
            .resume_held_task(AGENT, "t1", &rev("e:1"))
            .unwrap()
            .unwrap();
        assert_eq!(change.card.info.state, HeldTaskState::Resumed);
        assert_eq!(
            change.message.unwrap().text,
            "Resumed from the app: Task t1"
        );
        assert!(
            store
                .resume_held_task(AGENT, "t1", &rev("e:1"))
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .resume_held_task(AGENT, "missing", &rev("e:1"))
                .unwrap()
                .is_none()
        );
        // The resumed card is not released by the report that follows.
        let changes = store
            .report_held_tasks(AGENT, &home, &[task("t2", "r")])
            .unwrap();
        assert!(changes.is_empty());
        let expired = store.expire_held_tasks(AGENT).unwrap();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].card.info.state, HeldTaskState::Expired);
        assert!(
            expired[0]
                .message
                .as_ref()
                .unwrap()
                .text
                .starts_with("No longer tracked: Task t2.")
        );
        assert!(store.expire_held_tasks(AGENT).unwrap().is_empty());
    }

    #[test]
    fn a_resume_confirmed_after_a_release_still_says_the_person_resumed_it() {
        let (_dir, store, home) = store();
        store
            .report_held_tasks(AGENT, &home, &[task("t1", "r")])
            .unwrap();
        store.report_held_tasks(AGENT, &home, &[]).unwrap();
        let change = store
            .resume_held_task(AGENT, "t1", &rev("e:1"))
            .unwrap()
            .unwrap();
        assert_eq!(change.card.info.state, HeldTaskState::Resumed);
    }

    fn rev(revision: &str) -> HeldTaskRevision {
        HeldTaskRevision::new(revision).unwrap()
    }

    fn at(id: &str, revision: &str) -> HeldTask {
        HeldTask {
            revision: rev(revision),
            ..task(id, "r")
        }
    }

    #[test]
    fn a_report_read_before_a_resume_does_not_hold_the_card_again() {
        let (_dir, store, home) = store();
        store
            .report_held_tasks(AGENT, &home, &[at("t1", "e:1")])
            .unwrap();
        store
            .resume_held_task(AGENT, "t1", &rev("e:1"))
            .unwrap()
            .unwrap();
        let before = store.newest_seq().unwrap();
        // The same hold, listed late: nothing changes, nobody is notified.
        assert!(
            store
                .report_held_tasks(AGENT, &home, &[at("t1", "e:1")])
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.newest_seq().unwrap(), before);
        assert_eq!(
            store.held_task(AGENT, "t1").unwrap().unwrap().info.state,
            HeldTaskState::Resumed
        );
        // Held again, at a new revision: a new hold.
        let changes = store
            .report_held_tasks(AGENT, &home, &[at("t1", "e:5")])
            .unwrap();
        assert_eq!(changes[0].card.info.state, HeldTaskState::Held);
        assert_eq!(changes[0].message.as_ref().unwrap().kind, "notify");
    }

    #[test]
    fn a_resume_confirmed_for_an_earlier_hold_does_not_mark_a_newer_one() {
        let (_dir, store, home) = store();
        store
            .report_held_tasks(AGENT, &home, &[at("t1", "e:1")])
            .unwrap();
        // Held at a new revision before the confirmation is handled.
        store
            .report_held_tasks(AGENT, &home, &[at("t1", "e:2")])
            .unwrap();
        assert!(
            store
                .resume_held_task(AGENT, "t1", &rev("e:1"))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store.held_task(AGENT, "t1").unwrap().unwrap().info.state,
            HeldTaskState::Held
        );
    }

    #[test]
    fn a_card_that_no_longer_reads_is_left_out_and_written_again() {
        let (_dir, store, home) = store();
        store
            .report_held_tasks(AGENT, &home, &[task("t1", "r"), task("t2", "r")])
            .unwrap();
        store
            .db
            .execute(
                "UPDATE held_tasks SET body = '{\"not\":\"a task\"}' WHERE task = 't1'",
                [],
            )
            .unwrap();
        store
            .db
            .execute(
                "UPDATE held_tasks SET state = 'later' WHERE task = 't2'",
                [],
            )
            .unwrap();
        // Neither ends a sync nor a report.
        assert!(store.held_tasks_for(OWNER).unwrap().is_empty());
        assert!(store.held_task(AGENT, "t1").unwrap().is_none());
        assert!(
            store
                .report_held_tasks(AGENT, &home, &[])
                .unwrap()
                .is_empty()
        );
        // Listed again, it is written again, with a revision past the old one.
        let changes = store
            .report_held_tasks(AGENT, &home, &[task("t1", "r")])
            .unwrap();
        assert_eq!(changes[0].card.info.state, HeldTaskState::Held);
        assert_eq!(changes[0].card.info.revision, 1);
        assert_eq!(store.held_tasks_for(OWNER).unwrap().len(), 1);
    }

    #[test]
    fn forgetting_an_agent_removes_its_cards() {
        let (_dir, store, home) = store();
        store
            .report_held_tasks(AGENT, &home, &[task("t1", "r")])
            .unwrap();
        store.forget_agent(AGENT, OWNER, "phone").unwrap();
        assert!(store.held_task(AGENT, "t1").unwrap().is_none());
        let left: i64 = store
            .db
            .query_row("SELECT COUNT(*) FROM held_tasks", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0, "no row is left to come back with a Home");
    }

    #[test]
    fn a_database_from_before_held_tasks_opens_with_its_messages() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let db = Connection::open(&path).unwrap();
        // The shape enclos 0.5.0 wrote, with no held_task column.
        db.execute_batch(
            "CREATE TABLE conversations (id TEXT PRIMARY KEY, sandbox TEXT NOT NULL,
               agent TEXT NOT NULL, owner TEXT NOT NULL, created INTEGER NOT NULL);
             CREATE TABLE messages (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
               conversation TEXT NOT NULL, person TEXT, text TEXT NOT NULL, kind TEXT NOT NULL,
               at INTEGER NOT NULL, question TEXT);
             INSERT INTO conversations VALUES ('c1', 'lab', 'main', 'owner@example.com', 1);
             INSERT INTO messages (id, conversation, person, text, kind, at)
               VALUES ('m1', 'c1', NULL, 'hello', 'reply', 1);",
        )
        .unwrap();
        drop(db);
        let store = Store::open(&path).unwrap();
        let messages = store.since(OWNER, 0).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].held_task, None);
        assert!(store.held_tasks_for(OWNER).unwrap().is_empty());
    }

    fn paired_device(store: &Store, id: &str, person: &str, key_byte: u8) -> Device {
        let device = Device {
            id: id.into(),
            name: "phone".into(),
            person: person.into(),
            noise_key: vec![key_byte; 32],
            device_key: vec![key_byte.wrapping_add(1); 65],
            push_key: vec![3; 32],
            push_token: None,
            paired: 1,
            seen: None,
            node: None,
        };
        store.add_device(&device).unwrap();
        device
    }

    #[test]
    fn complete_held_tasks_for_host_returns_exact_held_and_answered_set() {
        let (_dir, store, home) = store();
        store.set_host(OWNER).unwrap();
        let host_device = paired_device(&store, "d-host", OWNER, 1);

        // Empty set is Complete(vec![]).
        assert_eq!(
            store
                .complete_held_tasks_for_host(OWNER, &host_device)
                .unwrap(),
            CompleteHeldTasksSnapshot::Complete(vec![])
        );

        // Held + answered + released: only held and answered are in-scope.
        store
            .report_held_tasks(
                AGENT,
                &home,
                &[
                    task("t_held", "r1"),
                    task("t_ans", "r2"),
                    task("t_rel", "r3"),
                ],
            )
            .unwrap();
        let ans_rev = store
            .held_task(AGENT, "t_ans")
            .unwrap()
            .unwrap()
            .info
            .revision;
        store
            .answer_held_task(AGENT, "t_ans", ans_rev, "Yes")
            .unwrap();
        store
            .report_held_tasks(AGENT, &home, &[task("t_held", "r1"), task("t_ans", "r2")])
            .unwrap();

        let CompleteHeldTasksSnapshot::Complete(cards) = store
            .complete_held_tasks_for_host(OWNER, &host_device)
            .unwrap()
        else {
            panic!("expected Complete snapshot");
        };
        let ids: Vec<(&str, HeldTaskState)> = cards
            .iter()
            .map(|c| (c.info.task.as_str(), c.info.state))
            .collect();
        assert_eq!(
            ids,
            vec![
                ("t_held", HeldTaskState::Held),
                ("t_ans", HeldTaskState::Answered),
            ]
        );
    }

    #[test]
    fn complete_held_tasks_for_host_fails_closed_on_unreadable_unknown_state_and_orphan_rows() {
        let (_dir, store, home) = store();
        store.set_host(OWNER).unwrap();
        let host_device = paired_device(&store, "d-host", OWNER, 1);

        // Unreadable body in an in-scope row.
        store
            .report_held_tasks(AGENT, &home, &[task("t1", "r")])
            .unwrap();
        store
            .db
            .execute(
                "UPDATE held_tasks SET body = '{\"corrupt\":true}' WHERE task = 't1'",
                [],
            )
            .unwrap();
        assert!(matches!(
            store
                .complete_held_tasks_for_host(OWNER, &host_device)
                .unwrap(),
            CompleteHeldTasksSnapshot::Incomplete(_)
        ));

        // Unknown/unclassifiable state.
        store
            .report_held_tasks(AGENT, &home, &[task("t1", "r")])
            .unwrap();
        store
            .db
            .execute(
                "UPDATE held_tasks SET state = 'later' WHERE task = 't1'",
                [],
            )
            .unwrap();
        assert!(matches!(
            store
                .complete_held_tasks_for_host(OWNER, &host_device)
                .unwrap(),
            CompleteHeldTasksSnapshot::Incomplete(_)
        ));

        // Orphan row with no conversation owner (simulating legacy/corrupt DB without FK enforcement).
        store.db.execute("PRAGMA foreign_keys = OFF", []).unwrap();
        store.db.execute("DELETE FROM held_tasks", []).unwrap();
        store
            .db
            .execute(
                "INSERT INTO held_tasks (agent, task, conversation, body, state, revision)
                 VALUES (?1, 'orphan', 'missing-conv', '{}', 'held', 0)",
                [AGENT],
            )
            .unwrap();
        assert!(matches!(
            store
                .complete_held_tasks_for_host(OWNER, &host_device)
                .unwrap(),
            CompleteHeldTasksSnapshot::Incomplete(_)
        ));
    }

    #[test]
    fn complete_held_tasks_for_host_rejects_non_host_and_revoked_device() {
        let (_dir, store, _home) = store();
        store.set_host(OWNER).unwrap();
        let host_device = paired_device(&store, "d-host", OWNER, 1);
        let guest_device = paired_device(&store, "d-guest", "guest@example.com", 2);

        assert_eq!(
            store
                .complete_held_tasks_for_host("guest@example.com", &guest_device)
                .unwrap(),
            CompleteHeldTasksSnapshot::NotHost
        );

        let mut wrong_key = host_device.clone();
        wrong_key.noise_key = vec![9; 32];
        assert_eq!(
            store
                .complete_held_tasks_for_host(OWNER, &wrong_key)
                .unwrap(),
            CompleteHeldTasksSnapshot::NotAuthorized
        );
    }
}
