//! The bridge's side of group conversations (ADR 0045;
//! `docs/protocol.md`, Groups): the discussions it runs, what a member's
//! messages do to them, and the person's `group.new` and `group.stop`. The
//! rules themselves, without I/O, are in `bridge::groups`.

#[cfg(test)]
#[path = "group_turns_tests.rs"]
mod tests;

use super::*;
use crate::bridge::groups::is_pass;

impl Hub {
    /// The person said `text` (message `seq`) in group `id`: a discussion
    /// starts, or waits for the running turn.
    pub(super) fn group_said(self: &Arc<Hub>, store: &Store, id: &str, seq: i64, text: &str) {
        if store.deletion_started(id).unwrap_or(true) {
            return;
        }
        let Ok(Some((_, handles))) = group_of(store, id) else {
            return;
        };
        {
            let mut groups = self.groups.lock().unwrap_or_else(crate::bridge::poisoned);
            match groups.get_mut(id) {
                Some(d) if d.running.is_some() => d.wait_for(seq, text),
                _ => {
                    groups.insert(id.to_owned(), Discussion::new(seq, text, &handles));
                }
            }
        }
        self.advance(store, id);
    }

    /// Starts group `id`'s next turn, if one is due: the member is sent the
    /// group's messages it has not seen, under the group's id. A member
    /// that cannot be reached fails its turn, and the next goes on.
    pub(super) fn advance(self: &Arc<Hub>, store: &Store, id: &str) {
        if store.deletion_started(id).unwrap_or(true) {
            return;
        }
        let Ok(Some((sandbox, handles))) = group_of(store, id) else {
            return;
        };
        let owner = store.owner(id).ok().flatten().unwrap_or_default();
        let title = store
            .conversation_info(id)
            .ok()
            .flatten()
            .and_then(|c| c.title)
            .unwrap_or_else(|| handles.join(", "));
        loop {
            let seen: HashMap<String, i64> =
                store.members(id).unwrap_or_default().into_iter().collect();
            let position = |m: &str| seen.get(m).copied().unwrap_or(0);
            // A member has something to be given when another's words came
            // after the last message it was given: its own reply does not
            // count, and its position never passes a message it was not
            // given, such as the person's sent while its turn ran.
            let fresh: HashSet<&str> = handles
                .iter()
                .map(String::as_str)
                .filter(|m| store.news_for(id, m, position(m)).unwrap_or(false))
                .collect();
            let sent = match new_id()
                .map_err(|e| e.to_string())
                .and_then(|i| MessageId::new(i).map_err(|e| e.to_string()))
            {
                Ok(sent) => sent,
                Err(e) => return eprintln!("enclos app: group {id}: {e}"),
            };
            let mut groups = self.groups.lock().unwrap_or_else(crate::bridge::poisoned);
            let Some(d) = groups.get_mut(id) else { return };
            // A newer message of the person's waited for the turn that ran.
            if d.running.is_none()
                && let Some((seq, text)) = d.pending.take()
            {
                *d = Discussion::new(seq, &text, &handles);
            }
            let next = d.next_turn(&handles, |m| fresh.contains(m));
            let Some((member, direct)) = next else {
                drop(groups);
                self.deliver_group_state(store, id);
                return;
            };
            let (source, round) = (d.source, d.round);
            let turn = turn_id(id, source, round, &member);
            // What the member is given: the messages after its position,
            // the newest that a prompt holds and one more, which tells it
            // that earlier ones were left out; its position then moves to
            // the last of them, and no further.
            let unseen = store
                .newest_after(id, position(&member), crate::bridge::groups::MAX_UNSEEN + 1)
                .unwrap_or_default();
            let given = unseen.last().map_or(position(&member), |m| m.seq);
            // Running before it is sent, under the lock: a second call (the
            // person's new message as a reply lands) finds the group busy
            // instead of sending a turn of its own, and the member's reply
            // cannot come before the bridge knows what it answers.
            d.started(
                &member,
                turn.clone(),
                sent.as_str().to_owned(),
                given,
                direct,
            );
            let _ = store.turn(
                &turn,
                id,
                source,
                round,
                &member,
                "running",
                Some(sent.as_str()),
                Some(given),
                None,
            );
            drop(groups);
            self.deliver_group_state(store, id);
            let own = From::Member(member.clone());
            let said: Vec<Said> = unseen
                .iter()
                .filter(|m| m.kind != "status" && m.kind != "task_event" && m.from != own)
                .map(|m| Said {
                    member: match &m.from {
                        From::Member(a) => Some(a.as_str()),
                        _ => None,
                    },
                    person: match &m.from {
                        From::Person(p) => p.split('@').next().unwrap_or(p),
                        _ => "",
                    },
                    text: &m.text,
                })
                .collect();
            let others: Vec<String> = handles.iter().filter(|h| **h != member).cloned().collect();
            let text = prompt(&title, &member, &others, &said, direct);
            if !self.runs(id, &turn) {
                return; // stopped meanwhile
            }
            match self.send_to(
                store,
                &format!("{sandbox}/{member}"),
                id,
                &owner,
                &sent,
                &text,
            ) {
                Ok(()) => {
                    let _ = store.saw(id, &member, given);
                    return;
                }
                Err(e) => {
                    let mut groups = self.groups.lock().unwrap_or_else(crate::bridge::poisoned);
                    match groups.get_mut(id) {
                        Some(d) if d.running.as_ref().is_some_and(|r| r.turn == turn) => {
                            d.failed();
                        }
                        _ => return,
                    }
                    drop(groups);
                    let _ = store.turn_status(&turn, "failed", Some(&e));
                }
            }
        }
    }

    /// `member`'s reply to plugin message `sent`, which ended its turn in
    /// group `id`, was `stored` or not. Stored, the turn is replied. Not
    /// stored (the database failed), the turn failed, as if no reply came:
    /// the plugin sends the reply again, which is then kept as a reply to
    /// a failed turn, and not dropped as one to a turn replied already.
    pub(super) fn turn_replied(
        &self,
        store: &Store,
        id: &str,
        member: &str,
        sent: Option<&str>,
        stored: bool,
    ) {
        let Some(sent) = sent else { return };
        let Ok(Some((turn, _, _))) = store.turn_sent(sent, id, member) else {
            return;
        };
        if stored {
            let _ = store.turn_status(&turn, "replied", None);
            return;
        }
        let _ = store.turn_status(&turn, "failed", Some("its reply could not be stored"));
        // group.state says so when the next turn starts (`advance`)
        if let Some(d) = self
            .groups
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .get_mut(id)
            && d.turns.get(member).is_some_and(|t| t == "replied")
        {
            d.turns.insert(member.to_owned(), "failed".to_owned());
        }
    }

    /// Whether `turn` is group `id`'s running turn.
    fn runs(&self, id: &str, turn: &str) -> bool {
        self.groups
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .get(id)
            .and_then(|d| d.running.as_ref())
            .is_some_and(|r| r.turn == turn)
    }

    /// A message of `member`'s to group `id`, with `files` when it carries
    /// any: `Some(true)` for the reply that ends its running turn, to keep,
    /// then go on; `Some(false)` for one to keep (what it says before its
    /// reply, after it for the same turn, or on its own); `None` for one to
    /// drop (a pass, or the reply to a turn that was stopped).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn member_said(
        self: &Arc<Hub>,
        store: &Store,
        id: &str,
        members: &[String],
        member: &str,
        reply_to: Option<&str>,
        text: &str,
        files: bool,
        kind: &str,
    ) -> Option<bool> {
        // Its runtime about one of its tasks (ADR 0071): kept, and
        // neither its reply nor something it says, whose mentions would ask
        // the members it names for a turn.
        if kind == "task_event" {
            return Some(false);
        }
        // The group's members, as the caller read them: not read again,
        // where a failing store would read as no group
        let handles = members.to_vec();
        let mut groups = self.groups.lock().unwrap_or_else(crate::bridge::poisoned);
        if let Some(d) = groups.get_mut(id)
            && let Some(run) = &d.running
            && run.member == member
            && reply_to == Some(run.sent.as_str())
        {
            let turn = run.turn.clone();
            let ended = d.replied(text, files, &handles);
            drop(groups);
            return match ended {
                // Recorded replied once the reply is stored (`turn_replied`)
                Ended::Replied => Some(true),
                Ended::Passed => {
                    let _ = store.turn_status(&turn, "passed", None);
                    self.advance(store, id);
                    None
                }
                Ended::Failed(why) => {
                    let _ = store.turn_status(&turn, "failed", Some(&why));
                    self.advance(store, id);
                    None
                }
            };
        }
        drop(groups);
        // The runtime's answer to the bridge's /stop: the "Stopped" line says it.
        if reply_to.is_some_and(|r| {
            self.stops
                .lock()
                .unwrap_or_else(crate::bridge::poisoned)
                .remove(r)
        }) {
            return None;
        }
        // A reply to no running turn of its own: what the member said, kept,
        // unless the person stopped that turn, or it is a pass. Its turn
        // ended with its first message; the others it sends for the same
        // turn (Hermes sends a reply's files after its text, or the plugin
        // sends again one the bridge could not store) are kept, and end no
        // turn. One sent again under an id stored already is the store's
        // to drop. Its turn failed (the bridge restarted, no reply in
        // time): the reply that comes yet makes it replied.
        if kind == "reply"
            && let Some(sent) = reply_to
        {
            match store.turn_sent(sent, id, member) {
                Ok(Some((_, status, _))) if status == "cancelled" => return None,
                Ok(Some(_)) if is_pass(text) && !files => return None,
                Ok(Some((turn, status, _))) => {
                    if status == "failed" {
                        let _ = store.turn_status(&turn, "replied", None);
                    }
                    self.also_said(store, id, member, &turn, text, &handles);
                    return Some(false);
                }
                // Not a turn's: the member answered on its own.
                _ => {}
            }
        }
        // What it says while its turn runs, before its reply.
        let running = self
            .groups
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .get(id)
            .and_then(|d| d.running.as_ref())
            .filter(|r| r.member == member)
            .map(|r| r.turn.clone());
        if let Some(turn) = running {
            self.also_said(store, id, member, &turn, text, &handles);
        }
        Some(false)
    }

    /// `member` said `text` in group `id` for its turn `turn`, besides the
    /// reply that ends it (`Discussion::also_said`): the members it
    /// mentions are asked for a turn while the discussion goes on, and a
    /// late reply to a failed turn shows as replied.
    fn also_said(
        &self,
        store: &Store,
        id: &str,
        member: &str,
        turn: &str,
        text: &str,
        handles: &[String],
    ) {
        let changed = self
            .groups
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .get_mut(id)
            .is_some_and(|d| d.also_said(member, turn, text, handles));
        if changed {
            self.deliver_group_state(store, id);
        }
    }

    /// The person stopped group `id`'s discussion: what is queued is
    /// cancelled, and the running member's exact ingress is asked to abort.
    pub(super) fn group_stop(self: &Arc<Hub>, store: &Store, id: &str) {
        let Ok(Some((sandbox, _))) = group_of(store, id) else {
            return;
        };
        let running = self
            .groups
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .get_mut(id)
            .filter(|discussion| discussion.state != "stopped")
            .and_then(Discussion::stop);
        if let Some(run) = running {
            let _ = store.turn_status(&run.turn, "cancelled", None);
            // The running member's exact ingress is asked to abort, when its
            // plugin advertises `abort`; an older one is sent no runtime
            // text command. Written through the plugin's own lock.
            let name = format!("{sandbox}/{}", run.member);
            let out = if self.plugin(&name).is_ok() {
                self.plugins
                    .lock()
                    .unwrap_or_else(crate::bridge::poisoned)
                    .get(&name)
                    .filter(|plugin| plugin.capabilities.contains(&Capability::Abort))
                    .map(|plugin| Arc::clone(&plugin.out))
            } else {
                None
            };
            let sent = out.is_some_and(|out| {
                let (Ok(conversation), Ok(of)) =
                    (ConversationId::new(id), MessageId::new(&run.sent))
                else {
                    return false;
                };
                out.lock()
                    .unwrap_or_else(crate::bridge::poisoned)
                    .writer
                    .send(FromBridge::TurnAbort { conversation, of })
                    .is_ok()
            });
            if !sent
                && let Some(discussion) = self
                    .groups
                    .lock()
                    .unwrap_or_else(crate::bridge::poisoned)
                    .get_mut(id)
                && discussion.state == "stopped"
            {
                discussion.reason =
                    Some("The run continues in the runtime. Its reply will be dropped.".to_owned());
            }
        }
        self.deliver_group_state(store, id);
    }

    /// Fails the turns that ran longer than [`TURN_TIMEOUT`], and goes on.
    pub(super) fn expire_turns(self: &Arc<Hub>, store: &Store) {
        let late: Vec<(String, String)> = self
            .groups
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .iter_mut()
            .filter_map(|(id, d)| {
                let run = d
                    .running
                    .as_ref()
                    .filter(|r| r.started.elapsed() > TURN_TIMEOUT)?;
                let turn = run.turn.clone();
                d.failed();
                Some((id.clone(), turn))
            })
            .collect();
        for (id, turn) in late {
            let _ = store.turn_status(&turn, "failed", Some("no reply in 15 minutes"));
            self.advance(store, &id);
        }
    }

    /// Fails the running turns of `agent` (`sandbox/agent`), and goes on:
    /// the one sent as plugin message `sent`, which its plugin answered
    /// with an `error`, or, with no `sent`, every one, its plugin
    /// connection closed. Waiting for [`TURN_TIMEOUT`] would hold the
    /// group for nothing.
    pub(super) fn fail_turns(
        self: &Arc<Hub>,
        store: &Store,
        agent: &str,
        sent: Option<&str>,
        why: &str,
    ) {
        let Some((sandbox, member)) = agent.split_once('/') else {
            return;
        };
        let failed: Vec<(String, String)> = self
            .groups
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .iter_mut()
            .filter_map(|(id, d)| {
                let run = d.running.as_ref()?;
                if run.member != member || sent.is_some_and(|s| s != run.sent) {
                    return None;
                }
                if !matches!(group_of(store, id), Ok(Some((s, _))) if s == sandbox) {
                    return None;
                }
                let turn = run.turn.clone();
                d.failed();
                Some((id.clone(), turn))
            })
            .collect();
        for (id, turn) in failed {
            let _ = store.turn_status(&turn, "failed", Some(why));
            self.advance(store, &id);
        }
    }

    /// The turns left running when the bridge stopped: failed, and their
    /// discussions ended, which `group.state` says; the person's next
    /// message starts a new one (ADR 0045).
    pub(super) fn restarted(&self, store: &Store) {
        let mut groups = self.groups.lock().unwrap_or_else(crate::bridge::poisoned);
        for (turn, conversation, member) in store.running_turns().unwrap_or_default() {
            let _ = store.turn_status(&turn, "failed", Some("the bridge restarted"));
            groups.insert(conversation, Discussion::interrupted(&member, &turn));
        }
    }

    /// Where group `id`'s discussion is; settled, with no turns, before the first.
    pub(super) fn group_state(&self, store: &Store, id: &str) -> Option<GroupState> {
        let (sandbox, handles) = group_of(store, id).ok()??;
        let groups = self.groups.lock().unwrap_or_else(crate::bridge::poisoned);
        let d = groups.get(id);
        Some(GroupState {
            conversation: ConversationId::new(id).ok()?,
            state: d.map_or("settled".to_owned(), |d| d.state.clone()),
            round: d.map_or(0, |d| d.round),
            max_rounds: MAX_ROUNDS,
            members: handles
                .iter()
                .map(|h| MemberTurn {
                    agent: format!("{sandbox}/{h}"),
                    turn: d.and_then(|d| d.turns.get(h).cloned()),
                })
                .collect(),
            reason: d.and_then(|d| d.reason.clone()),
        })
    }

    /// Sends where group `id`'s discussion is to its owner's devices.
    pub(super) fn deliver_group_state(&self, store: &Store, id: &str) {
        if let (Some(state), Ok(Some(owner))) = (self.group_state(store, id), store.owner(id)) {
            self.deliver(&owner, ToDevice::GroupState(state));
        }
    }

    /// Sends `text` to `agent`'s plugin as `person`'s message in
    /// `conversation`, as plugin message `sent`, opening the plugin
    /// connection if it is not.
    fn send_to(
        self: &Arc<Hub>,
        store: &Store,
        agent: &str,
        conversation: &str,
        person: &str,
        sent: &MessageId,
        text: &str,
    ) -> Result<(), String> {
        self.plugin(agent)?;
        let conversation = ConversationId::new(conversation).map_err(|e| e.to_string())?;
        let person = Person::new(person).map_err(|e| e.to_string())?;
        // Written outside the plugins lock, through the plugin's own
        let out = {
            let plugins = self.plugins.lock().unwrap_or_else(crate::bridge::poisoned);
            let plugin = plugins
                .get(agent)
                .ok_or_else(|| format!("{agent}'s app channel closed"))?;
            Arc::clone(&plugin.out)
        };
        let host =
            store.host_person().map_err(|e| e.to_string())?.as_deref() == Some(person.as_str());
        let mut out = out.lock().unwrap_or_else(crate::bridge::poisoned);
        if text != "/stop"
            && store
                .deletion_started(conversation.as_str())
                .map_err(|e| e.to_string())?
        {
            return Err("This conversation is being deleted.".into());
        }
        out.writer
            .send_as(
                sent,
                FromBridge::MessageIn {
                    spoken: false,
                    conversation,
                    person,
                    text: text.to_owned(),
                    host: Some(host),
                    // A group refuses files (ADR 0076), so a turn has none.
                    files: Vec::new(),
                    // A group turn is never the host's person's alone, so
                    // never signed: it grants no owner authority (ADR 0077).
                    signed: None,
                },
            )
            .map_err(|e| e.to_string())
    }

    /// [`Hub::member_said`], with group `id`'s members read from the store.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn group_reply(
        self: &Arc<Hub>,
        store: &Store,
        id: &str,
        member: &str,
        reply_to: Option<&str>,
        text: &str,
        files: bool,
        kind: &str,
    ) -> Option<bool> {
        let (_, handles) = group_of(store, id).ok()??;
        self.member_said(store, id, &handles, member, reply_to, text, files, kind)
    }
}

/// The person's `group.new`: two to six known agents of one sandbox, each
/// once, under an id no conversation has (ADR 0045). The same request
/// again, after an answer that was lost, is answered with the group as it
/// is. `Ok(Err(why))` for a request refused, to say to the device; `Err`
/// for the bridge's database failing.
pub(super) fn new_group(
    hub: &Hub,
    store: &Store,
    person: &str,
    id: &str,
    members: &[String],
    title: Option<String>,
) -> Result<Result<(), String>, String> {
    let host = store.host_person().map_err(|e| e.to_string())?;
    let mut sandbox = None;
    let mut names: Vec<String> = Vec::new();
    for m in members {
        let Some((s, n)) = m.split_once('/') else {
            continue;
        };
        if hub.sees_agent_with_host(host.as_deref(), person, m)
            && sandbox.get_or_insert(s.to_owned()) == s
            && !names.iter().any(|x| x == n)
        {
            names.push(n.to_owned());
        }
    }
    let shape = format!(
        "a group has {MIN_MEMBERS} to {MAX_MEMBERS} known agents of one sandbox, each once"
    );
    let Some(sandbox) = sandbox else {
        return Ok(Err(shape));
    };
    if names.len() != members.len() || !(MIN_MEMBERS..=MAX_MEMBERS).contains(&names.len()) {
        return Ok(Err(shape));
    }
    if is_home(id) {
        return Ok(Err("a group cannot have a Home's id".to_owned()));
    }
    if let Some((s, agent, owner)) = store.conversation_of(id).map_err(|e| e.to_string())? {
        let same = owner == person
            && agent.is_empty()
            && s == sandbox
            && group_of(store, id)
                .map_err(|e| e.to_string())?
                .is_some_and(|(_, handles)| handles == names);
        if !same {
            return Ok(Err(format!("conversation {id} exists already")));
        }
    } else {
        // Made meanwhile by another `group.new` with this id: theirs
        let (owner, made) = store
            .group(id, &sandbox, &names, person)
            .map_err(|e| e.to_string())?;
        if owner != person || made != names {
            return Ok(Err(format!("conversation {id} exists already")));
        }
        let name = title
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| names.join(", "));
        store
            .name(id, &name, BY_PERSON)
            .map_err(|e| e.to_string())?;
    }
    hub.deliver_conversation(store, person, id);
    hub.deliver_group_state(store, id);
    Ok(Ok(()))
}

/// The person's `group.stop`: only the group's owner stops it.
pub(super) fn stop_group(
    hub: &Arc<Hub>,
    store: &Store,
    person: &str,
    id: &str,
) -> Result<(), String> {
    if store.owner(id).map_err(|e| e.to_string())?.as_deref() == Some(person) {
        hub.group_stop(store, id);
    }
    Ok(())
}
