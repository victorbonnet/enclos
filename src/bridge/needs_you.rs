//! When the person is pinged for what waits on them (ADR 0096, proposed).
//!
//! Each open item of a person ([`super::open_items`]) has a row that says
//! how many times they were told of it and when to ping them next. One pass
//! ([`Hub::alert_person`]), run at each change of the open items and every
//! [`EVERY`], reads the items as they are now, brings the rows in line with
//! them and pushes what is due. An item resolved or dismissed loses its row,
//! which also stops a push of it that still waits or is tried again.
use super::*;
use crate::bridge::push::Job;
use crate::bridge::store::StoredHeldTask;
use enclos_protocol::approval::Approval;
use enclos_protocol::feature_progress::Availability;
use enclos_protocol::held_task::{DecisionOwner, WaitsOn};
use enclos_protocol::open_items::OpenItemKind;
use rusqlite::params;

/// How often the bridge looks for a ping that is due.
pub(super) const EVERY: Duration = Duration::from_secs(5);

/// What a started bridge waits before its first look, so that a phone that
/// was connected has come back.
pub(super) const SETTLE: Duration = Duration::from_secs(15);

const MINUTE: i64 = 60;

/// After the person was told once, then twice; daily from then on.
const REMIND_AFTER: [i64; 2] = [30 * MINUTE, 120 * MINUTE];
const DAY: i64 = 24 * 60 * MINUTE;

/// A reminder takes along the items due this soon after it.
const TOGETHER: i64 = 20 * MINUTE;

/// The least time between the end of a connection and a reminder.
const AFTER_CONNECTION: i64 = 15 * MINUTE;

/// How long the refusals of a sandbox's proxy are gathered for one ping.
const GATHER_REFUSALS: i64 = MINUTE;

/// The least time between two first pings for one sandbox's policy requests.
const POLICY_EVERY: i64 = 10 * MINUTE;

/// When a policy request that cannot be approved is looked at again.
const UNAVAILABLE_AGAIN: i64 = 10 * MINUTE;

/// A held task is pinged for as its report is stored; one found with no row
/// after this was missed, by a bridge that stopped in between.
const MISSED_HOLD: i64 = 10;

/// What is given to agents' channels to connect before the one ping for the
/// items that waited when a bridge first kept these rows.
const BACKLOG_AFTER: i64 = 2 * MINUTE;

/// The `settings` row with the time since when the bridge has kept rows: an
/// item older than that with no row was never news here.
const SINCE: &str = "needs_you_alerts_since";

/// The kind of a row that is no open item: an alert of the host itself.
const HOST: &str = "host";

/// An item's kind, its agent (a policy request's sandbox) and its id.
type Key = (String, String, String);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    /// How many times the person was told: shown it on a connected device,
    /// or pinged. 0: not yet.
    told: i64,
    /// When to ping, in Unix seconds.
    due: i64,
    /// A host alert's words.
    text: Option<String>,
}

enum What {
    Question {
        agent: String,
        conversation: String,
        text: String,
    },
    Held(Box<StoredHeldTask>),
    Policy(Box<Approval>),
    Host(String),
}

/// Something the person can act on now.
struct Ask {
    key: Key,
    since: i64,
    what: What,
}

/// A push's outer number and the plaintext of its preview.
type Preview = (i64, Vec<u8>);

/// Pushes under way for the rows `keys`, told `n` times with them. Dropped
/// with the last of them, whatever became of it, it settles the rows; a
/// bridge that stops before that pings again when it starts
/// ([`Hub::resume_alerts`]).
pub(super) struct Sending {
    store_path: PathBuf,
    devices: Arc<Mutex<HashMap<String, Route>>>,
    person: String,
    keys: Vec<(Key, i64)>,
}

impl Sending {
    /// Whether one of the items still waits as it did when the push was
    /// made, and none of the person's devices has connected.
    pub(super) fn current(&self) -> bool {
        let connected = connected(&self.devices, &self.person);
        let Ok(store) = Store::open(&self.store_path) else {
            return false;
        };
        if connected {
            // The device gets the items as it syncs: seen, unless its
            // connection turns out to be dead ([`Hub::unheard`]).
            self.each(&store, "UPDATE needs_you_alerts SET live=?6 WHERE person=?1 AND kind=?2 AND agent=?3 AND item=?4 AND told=?5", Some(now()));
            return false;
        }
        self.keys.iter().any(|(key, told)| {
            store
                .alert_row(&self.person, key)
                .is_ok_and(|row| row.is_some_and(|row| row.told == *told))
        })
    }

    fn each(&self, store: &Store, sql: &str, at: Option<i64>) {
        for ((kind, agent, item), told) in &self.keys {
            let done = match at {
                Some(at) => store
                    .db
                    .execute(sql, params![self.person, kind, agent, item, told, at]),
                None => store
                    .db
                    .execute(sql, params![self.person, kind, agent, item, told]),
            };
            if let Err(e) = done {
                eprintln!("enclos app: a ping cannot be recorded: {e}");
            }
        }
    }
}

impl Drop for Sending {
    fn drop(&mut self) {
        if let Ok(store) = Store::open(&self.store_path) {
            self.each(&store, "UPDATE needs_you_alerts SET sending=0 WHERE person=?1 AND kind=?2 AND agent=?3 AND item=?4 AND told=?5", None);
        }
    }
}

fn connected(devices: &Mutex<HashMap<String, Route>>, person: &str) -> bool {
    devices
        .lock()
        .unwrap_or_else(crate::bridge::poisoned)
        .values()
        .any(|(owner, _, _)| owner == person)
}

/// When to remind a person told `told` times, the last at `at`.
fn next(told: i64, at: i64) -> i64 {
    at + usize::try_from(told - 1)
        .ok()
        .and_then(|i| REMIND_AFTER.get(i))
        .unwrap_or(&DAY)
}

/// The kind of a preview about no single item (`docs/protocol.md`,
/// Notifications), and the topic it goes under.
const NEEDS_YOU: &str = crate::bridge::push::NEEDS_YOU;

/// A preview of `kind`. An app that does not read `kind` shows it as a
/// message of `conversation` from `agent`, so it always names both.
pub(super) fn conversation_preview(
    kind: &str,
    agent: &str,
    conversation: &str,
    text: &str,
) -> Vec<u8> {
    serde_json::json!({
        "kind": kind,
        "agent": agent,
        "conversation": conversation,
        "text": crate::bridge::store::preview_text(text),
    })
    .to_string()
    .into_bytes()
}

/// A preview that belongs to no message. `topic` stands for a conversation
/// no phone has, so its number, the time, holds back none of a conversation's
/// messages, and tapping it opens the app.
fn topic_preview(kind: &str, agent: &str, topic: &str, text: &str) -> Preview {
    (now(), conversation_preview(kind, agent, topic, text))
}

fn held_key(card: &StoredHeldTask) -> Key {
    (
        OpenItemKind::HeldTask.as_str().to_owned(),
        card.info.agent.clone(),
        card.info.task.to_string(),
    )
}

impl Hub {
    /// Pings `person` for what is due, when none of their devices is
    /// connected. An error leaves the rows for the next pass.
    pub(super) fn alert_person(&self, store: &Store, person: &str) {
        if self.push.is_none() {
            return;
        }
        if let Err(e) = self.alert_pass(store, person) {
            eprintln!("enclos app: could not look for what to ping about: {e}");
        }
    }

    /// [`Hub::alert_person`] for each person with a device to push to.
    pub(super) fn alert_everyone(&self, store: &Store) {
        let people: HashSet<String> = match store.devices() {
            Ok(devices) => devices
                .into_iter()
                .filter(|device| device.push_token.is_some())
                .map(|device| device.person)
                .collect(),
            Err(e) => return eprintln!("enclos app: no ping: cannot read the devices: {e}"),
        };
        for person in people {
            self.alert_person(store, &person);
        }
    }

    /// Before the bridge serves anything: pushes a stopped bridge had not
    /// finished are due again, and the first time a bridge keeps these rows,
    /// everything already open shares one ping.
    pub(super) fn resume_alerts(&self, store: &Store) -> Result<(), String> {
        let said = |e: rusqlite::Error| e.to_string();
        let now = now();
        store
            .db
            .execute(
                "UPDATE needs_you_alerts SET told=told-1, due=?1, sending=0 WHERE sending=1 AND told>0",
                [now],
            )
            .map_err(said)?;
        if store.alerts_since().map_err(said)?.is_some() {
            return Ok(());
        }
        let people: HashSet<String> = store
            .devices()
            .map_err(said)?
            .into_iter()
            .map(|device| device.person)
            .collect();
        for person in people {
            let (open, asks) = self.asks(store, &person)?;
            for key in open {
                // One nobody can act on yet stays out of that one ping.
                let ready = asks.iter().any(|ask| ask.key == key);
                let due = now
                    + if ready {
                        BACKLOG_AFTER
                    } else {
                        REMIND_AFTER[1]
                    };
                store.set_alert(&person, &key, 1, due, None).map_err(said)?;
            }
        }
        store
            .db
            .execute(
                "INSERT OR IGNORE INTO settings (name, value) VALUES (?1, ?2)",
                params![SINCE, now.to_string()],
            )
            .map_err(said)?;
        Ok(())
    }

    /// A device of `person`'s, last heard at `heard`, turned out to be gone:
    /// what was only shown to it since is news again.
    pub(super) fn unheard(&self, store: &Store, person: &str, heard: i64) {
        if let Err(e) = store.db.execute(
            "UPDATE needs_you_alerts SET told=0, due=?3, live=NULL, sending=0 WHERE person=?1 AND live>=?2",
            params![person, heard, now()],
        ) {
            eprintln!("enclos app: what a lost device missed cannot be read: {e}");
        }
        self.alert_person(store, person);
    }

    /// Tells the host's person of something wrong with the host itself:
    /// `text`, shown after "Needs you:" and cut at 120 characters with it.
    /// Pushed at once when they are away, or once they are, then with the
    /// reminders of an open item until [`Hub::clear_host_alert`]. Raising
    /// `key` again while it stands changes its words and pings no more. The
    /// app lists it nowhere: a connected device shows it only if the caller
    /// sends it something else.
    #[cfg_attr(not(test), expect(dead_code, reason = "for host-level alerts to come"))]
    pub(super) fn raise_host_alert(
        &self,
        store: &Store,
        key: &str,
        text: &str,
    ) -> rusqlite::Result<()> {
        let Some(person) = store.host_person()? else {
            return Ok(());
        };
        store.db.execute(
            "INSERT INTO needs_you_alerts (person, kind, agent, item, told, due, text)
             VALUES (?1, ?2, '', ?3, 0, ?4, ?5)
             ON CONFLICT(person, kind, agent, item) DO UPDATE SET text=excluded.text",
            params![person, HOST, key, now(), text],
        )?;
        self.alert_person(store, &person);
        Ok(())
    }

    /// Ends the alert `key`: no more reminder, nor a push of it that waits.
    #[cfg_attr(not(test), expect(dead_code, reason = "for host-level alerts to come"))]
    pub(super) fn clear_host_alert(&self, store: &Store, key: &str) -> rusqlite::Result<()> {
        store
            .db
            .execute(
                "DELETE FROM needs_you_alerts WHERE kind=?1 AND item=?2",
                [HOST, key],
            )
            .map(drop)
    }

    /// What is open for `person`, and of that what they can act on now.
    fn asks(&self, store: &Store, person: &str) -> Result<(HashSet<Key>, Vec<Ask>), String> {
        let mut open = HashSet::new();
        let mut asks = Vec::new();
        for item in self.collect_open_items(store, person)? {
            let kind = item.kind.as_str().to_owned();
            let agent = item.agent.clone().unwrap_or_default();
            let (key, what) = match item.kind {
                OpenItemKind::Question | OpenItemKind::RuntimeApproval => (
                    (kind, agent.clone(), item.id),
                    (!item.expired).then(|| What::Question {
                        agent,
                        conversation: item.conversation.map(|c| c.to_string()).unwrap_or_default(),
                        text: item.summary,
                    }),
                ),
                OpenItemKind::HeldTask => {
                    let card = store
                        .held_task(&agent, &item.id)
                        .map_err(|e| e.to_string())?;
                    // Only a hold the person explicitly owns is reminded of.
                    // The team's holds, those of an unknown owner (the field
                    // absent or `unknown`) and those of a silent source get
                    // no reminder (ADR 0080, 0095, 0096). An unknown owner's
                    // hold stays in Needs you; a legacy owner-less hold may
                    // keep its one arrival push (protocol.md).
                    let asks = item.waits_on == Some(WaitsOn::Person)
                        && matches!(item.availability, None | Some(Availability::Current));
                    let card = card.filter(|card| {
                        asks && !card.prior_answer_unresolved
                            && card.decision_owner == Some(DecisionOwner::Person)
                    });
                    (
                        (kind, agent, item.id),
                        card.map(|card| What::Held(Box::new(card))),
                    )
                }
                OpenItemKind::PolicyRequest => {
                    let Some(request) = store.approval(&item.id).map_err(|e| e.to_string())? else {
                        continue;
                    };
                    (
                        (kind, request.sandbox.clone(), item.id),
                        (request.state == "pending").then(|| What::Policy(Box::new(request))),
                    )
                }
            };
            open.insert(key.clone());
            asks.extend(what.map(|what| Ask {
                key,
                since: item.since,
                what,
            }));
        }
        Ok((open, asks))
    }

    fn alert_pass(&self, store: &Store, person: &str) -> Result<(), String> {
        let said = |e: rusqlite::Error| e.to_string();
        let _one = self.alerting.lock().unwrap_or_else(crate::bridge::poisoned);
        let devices: Vec<Device> = store
            .devices()
            .map_err(said)?
            .into_iter()
            .filter(|device| device.person == person && device.push_token.is_some())
            .collect();
        if devices.is_empty() {
            return Ok(());
        }
        let (open, mut asks) = self.asks(store, person)?;
        let mut rows = store.alert_rows(person).map_err(said)?;
        let now = now();
        let policy = OpenItemKind::PolicyRequest.as_str();
        for (key, row) in &rows {
            if key.0 == HOST {
                asks.push(Ask {
                    key: key.clone(),
                    since: now,
                    what: What::Host(row.text.clone().unwrap_or_default()),
                });
            } else if !open.contains(key) && (key.0 == policy || self.serves(&key.1)) {
                // An agent not served now shows none of its items: they may
                // be back with it, and are no news then.
                store.end_alert(person, key).map_err(said)?;
            }
        }
        let since = store.alerts_since().map_err(said)?.unwrap_or(0);
        for ask in &asks {
            let prompt = match &ask.what {
                What::Policy(request) => !request.agent.is_empty(),
                _ => true,
            };
            let row = match rows.get(&ask.key) {
                // An agent now asks for what its proxy was refused: not
                // gathered. One due later cannot be approved yet.
                Some(row)
                    if ask.key.0 == policy
                        && prompt
                        && row.told == 0
                        && (now + 1..=now + GATHER_REFUSALS).contains(&row.due) =>
                {
                    Row {
                        due: now,
                        ..row.clone()
                    }
                }
                Some(_) => continue,
                None if ask.since < since => Row {
                    told: 2,
                    due: next(2, now),
                    text: None,
                },
                None => Row {
                    told: 0,
                    due: now
                        + match &ask.what {
                            What::Held(_) => MISSED_HOLD,
                            _ if prompt => 0,
                            _ => GATHER_REFUSALS,
                        },
                    text: None,
                },
            };
            store
                .set_alert(person, &ask.key, row.told, row.due, None)
                .map_err(said)?;
            rows.insert(ask.key.clone(), row);
        }
        let told = |ask: &Ask| rows[&ask.key].told;
        let due = |ask: &Ask| rows[&ask.key].due;
        if connected(&self.devices, person) {
            for ask in &asks {
                if told(ask) == 0 {
                    // A host alert is on no screen of the app: it waits.
                    if !matches!(ask.what, What::Host(_)) {
                        store
                            .set_alert(person, &ask.key, 1, next(1, now), Some(now))
                            .map_err(said)?;
                    }
                } else if due(ask) < now + AFTER_CONNECTION {
                    store.postpone_alert(person, &ask.key, next(1, now))?;
                }
            }
            return Ok(());
        }

        let ping = |asks: &[&Ask], preview: &dyn Fn(bool) -> Preview| {
            let keys: Vec<_> = asks
                .iter()
                .map(|ask| (ask.key.clone(), told(ask) + 1))
                .collect();
            self.ping(store, &devices, keys, preview)
        };
        let mut sandboxes: HashMap<&str, Vec<&Ask>> = HashMap::new();
        for ask in &asks {
            match &ask.what {
                What::Host(text) if due(ask) <= now => ping(&[ask], &|_| {
                    let text = format!("Needs you: {text}");
                    topic_preview(NEEDS_YOU, "enclos", &format!("host:{}", ask.key.2), &text)
                })?,
                What::Policy(request) if told(ask) == 0 => {
                    sandboxes.entry(&request.sandbox).or_default().push(ask)
                }
                _ if told(ask) > 0 || due(ask) > now => {}
                What::Question {
                    agent,
                    conversation,
                    text,
                } => {
                    let seq = store.question_seq(&ask.key.2).map_err(said)?;
                    ping(&[ask], &|_| {
                        let text = format!("Needs you: {text}");
                        (
                            seq,
                            conversation_preview(&ask.key.0, agent, conversation, &text),
                        )
                    })?;
                }
                What::Held(card) => {
                    let seq = store
                        .held_notice_seq(card.info.conversation.as_str(), &ask.key.2)
                        .map_err(said)?
                        .unwrap_or_default();
                    ping(&[ask], &|quiet| (seq, held_tasks::ask_preview(card, quiet)))?;
                }
                What::Policy(_) | What::Host(_) => {}
            }
        }
        for (sandbox, asks) in sandboxes {
            let last = store.policy_pinged(person, sandbox).map_err(said)?;
            if !asks.iter().any(|ask| due(ask) <= now)
                || last.is_some_and(|last| (last..last + POLICY_EVERY).contains(&now))
            {
                continue;
            }
            let asks = self.approvable(store, person, asks)?;
            if asks.is_empty() {
                continue;
            }
            store
                .db
                .execute(
                    "INSERT INTO needs_you_policy_pings (person, sandbox, at) VALUES (?1, ?2, ?3)
                     ON CONFLICT(person, sandbox) DO UPDATE SET at=excluded.at",
                    params![person, sandbox, now],
                )
                .map_err(said)?;
            ping(&asks, &|_| {
                let text = match asks.len() {
                    1 => "Needs you: a policy request is waiting".to_owned(),
                    n => format!("Needs you: {n} policy requests are waiting"),
                };
                topic_preview(policy, sandbox, &format!("needs-you:{sandbox}"), &text)
            })?;
        }

        let reminded = |ask: &&Ask| told(ask) > 0 && !matches!(ask.what, What::Host(_));
        let ready: Vec<&Ask> = asks
            .iter()
            .filter(|ask| reminded(ask) && due(ask) <= now)
            .collect();
        if self.approvable(store, person, ready)?.is_empty() {
            return Ok(());
        }
        // Daily reminders fall in step, so the person gets one a day.
        let along = asks
            .iter()
            .filter(|ask| {
                reminded(ask) && due(ask) <= now + if told(ask) > 2 { DAY } else { TOGETHER }
            })
            .collect();
        let asks = self.approvable(store, person, along)?;
        ping(&asks, &|quiet| {
            let text = match asks.len() {
                1 => "Needs you: a request is still waiting".to_owned(),
                n => format!("Needs you: {n} requests are still waiting"),
            };
            let (seq, preview) = topic_preview(NEEDS_YOU, "enclos", NEEDS_YOU, &text);
            if quiet {
                // The generic reminder opens "Needs you" in every app that takes it.
                return (seq, held_tasks::DECISION_PREVIEW.to_vec());
            }
            (seq, preview)
        })
    }

    /// `asks` without the policy requests that can no longer be approved,
    /// which are looked at again later.
    fn approvable<'a>(
        &self,
        store: &Store,
        person: &str,
        asks: Vec<&'a Ask>,
    ) -> Result<Vec<&'a Ask>, String> {
        let engine = self.engine(crate::state::Wait::Background);
        let mut kept = Vec::new();
        for ask in asks {
            if let What::Policy(request) = &ask.what {
                let mut request = request.as_ref().clone();
                approvals::preview(&engine, &mut request);
                if !request.available {
                    store.postpone_alert(person, &ask.key, now() + UNAVAILABLE_AGAIN)?;
                    continue;
                }
            }
            kept.push(ask);
        }
        Ok(kept)
    }

    /// Pushes one ping for the rows `keys`, each with how many times the
    /// person was told with it, to `devices`, and records it first.
    /// `preview` makes a device's, given whether it takes quiet decisions.
    fn ping(
        &self,
        store: &Store,
        devices: &[Device],
        keys: Vec<(Key, i64)>,
        preview: &dyn Fn(bool) -> Preview,
    ) -> Result<(), String> {
        let (Some((pusher, _)), Some(first)) = (&self.push, devices.first()) else {
            return Ok(());
        };
        let sending = self.sending(store, &first.person, keys)?;
        for device in devices {
            let quiet = store.quiet_decisions(&device.id).unwrap_or(false);
            let (seq, preview) = preview(quiet);
            let sending = Arc::clone(&sending);
            pusher.push(Job {
                device: device.id.clone(),
                person: device.person.clone(),
                token: device.push_token.clone().unwrap_or_default(),
                push_key: device.push_key.clone(),
                seq,
                preview,
                decision_is_current: Some(Box::new(move || sending.current())),
            });
        }
        Ok(())
    }

    /// Records that `person` is told of `keys` by pushes about to be made.
    fn sending(
        &self,
        store: &Store,
        person: &str,
        keys: Vec<(Key, i64)>,
    ) -> Result<Arc<Sending>, String> {
        let at = now();
        let tx = store
            .db
            .unchecked_transaction()
            .map_err(|e| e.to_string())?;
        for ((kind, agent, item), told) in &keys {
            tx.execute(
                "INSERT INTO needs_you_alerts (person, kind, agent, item, told, due, sending)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)
                 ON CONFLICT(person, kind, agent, item)
                 DO UPDATE SET told=excluded.told, due=excluded.due, sending=1, live=NULL",
                params![person, kind, agent, item, told, next(*told, at)],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Arc::new(Sending {
            store_path: self.store_path.clone(),
            devices: Arc::clone(&self.devices),
            person: person.to_owned(),
            keys,
        }))
    }

    /// A held task's report added its notice `seq` for its person: shown to
    /// a connected device already, else pushed to each device that did not
    /// opt into quiet decisions, or to all for a source without them. Gives
    /// what the caller's own quiet pushes of it keep until they are done.
    pub(super) fn alert_held(
        &self,
        store: &Store,
        paired: &[Device],
        card: &StoredHeldTask,
        seq: i64,
    ) -> Option<Arc<Sending>> {
        let (pusher, _) = self.push.as_ref()?;
        let _one = self.alerting.lock().unwrap_or_else(crate::bridge::poisoned);
        let key = held_key(card);
        let at = now();
        if connected(&self.devices, &card.owner) {
            if let Err(e) = store.set_alert(&card.owner, &key, 1, next(1, at), Some(at)) {
                eprintln!("enclos app: a held task's ping cannot be recorded: {e}");
            }
            return None;
        }
        let sending = match self.sending(store, &card.owner, vec![(key, 1)]) {
            Ok(sending) => sending,
            Err(e) => {
                eprintln!("enclos app: a held task's ping cannot be recorded: {e}");
                return None;
            }
        };
        for device in paired.iter().filter(|device| device.person == card.owner) {
            let Some(token) = device.push_token.clone() else {
                continue;
            };
            if card.decision_owner.is_some()
                && !store.quiet_decisions(&device.id).is_ok_and(|quiet| !quiet)
            {
                continue;
            }
            let sending = Arc::clone(&sending);
            pusher.push(Job {
                device: device.id.clone(),
                person: device.person.clone(),
                token,
                push_key: device.push_key.clone(),
                seq,
                preview: held_tasks::ask_preview(card, false),
                decision_is_current: Some(Box::new(move || sending.current())),
            });
        }
        Some(sending)
    }

    /// The person need not be pinged for `card` now: it changed with no
    /// notice, or was just reminded of. Its reminders go on from here.
    pub(super) fn held_told(&self, store: &Store, card: &StoredHeldTask, again: bool) {
        if self.push.is_none() {
            return;
        }
        let _one = self.alerting.lock().unwrap_or_else(crate::bridge::poisoned);
        let key = held_key(card);
        let kept = store.alert_row(&card.owner, &key).and_then(|row| {
            let told = row.map_or(0, |row| row.told);
            if told > 0 && !again {
                return Ok(());
            }
            store.set_alert(&card.owner, &key, told.max(1), next(1, now()), None)
        });
        if let Err(e) = kept {
            eprintln!("enclos app: a held task's reminders cannot be recorded: {e}");
        }
    }
}

impl Store {
    fn alerts_since(&self) -> rusqlite::Result<Option<i64>> {
        use rusqlite::OptionalExtension as _;
        self.db
            .query_row(
                "SELECT CAST(value AS INTEGER) FROM settings WHERE name=?1",
                [SINCE],
                |row| row.get(0),
            )
            .optional()
    }

    fn alert_rows(&self, person: &str) -> rusqlite::Result<HashMap<Key, Row>> {
        self.db
            .prepare(
                "SELECT kind, agent, item, told, due, text FROM needs_you_alerts WHERE person=?1",
            )?
            .query_map([person], |row| {
                Ok((
                    (row.get(0)?, row.get(1)?, row.get(2)?),
                    Row {
                        told: row.get(3)?,
                        due: row.get(4)?,
                        text: row.get(5)?,
                    },
                ))
            })?
            .collect()
    }

    fn alert_row(&self, person: &str, key: &Key) -> rusqlite::Result<Option<Row>> {
        Ok(self.alert_rows(person)?.remove(key))
    }

    fn set_alert(
        &self,
        person: &str,
        (kind, agent, item): &Key,
        told: i64,
        due: i64,
        live: Option<i64>,
    ) -> rusqlite::Result<()> {
        self.db
            .execute(
                "INSERT INTO needs_you_alerts (person, kind, agent, item, told, due, live)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(person, kind, agent, item)
                 DO UPDATE SET told=excluded.told, due=excluded.due, live=excluded.live, sending=0",
                params![person, kind, agent, item, told, due, live],
            )
            .map(drop)
    }

    fn postpone_alert(
        &self,
        person: &str,
        (kind, agent, item): &Key,
        due: i64,
    ) -> Result<(), String> {
        self.db
            .execute(
                "UPDATE needs_you_alerts SET due=?5 WHERE person=?1 AND kind=?2 AND agent=?3 AND item=?4",
                params![person, kind, agent, item, due],
            )
            .map(drop)
            .map_err(|e| e.to_string())
    }

    fn end_alert(&self, person: &str, (kind, agent, item): &Key) -> rusqlite::Result<()> {
        self.db
            .execute(
                "DELETE FROM needs_you_alerts WHERE person=?1 AND kind=?2 AND agent=?3 AND item=?4",
                params![person, kind, agent, item],
            )
            .map(drop)
    }

    fn policy_pinged(&self, person: &str, sandbox: &str) -> rusqlite::Result<Option<i64>> {
        use rusqlite::OptionalExtension as _;
        self.db
            .query_row(
                "SELECT at FROM needs_you_policy_pings WHERE person=?1 AND sandbox=?2",
                [person, sandbox],
                |row| row.get(0),
            )
            .optional()
    }

    /// The `seq` of question `id`'s own message.
    fn question_seq(&self, id: &str) -> rusqlite::Result<i64> {
        self.db.query_row(
            "SELECT m.seq FROM questions q JOIN messages m ON m.id=q.ask_message WHERE q.id=?1",
            [id],
            |row| row.get(0),
        )
    }
}

#[cfg(test)]
#[path = "needs_you_tests.rs"]
mod tests;
