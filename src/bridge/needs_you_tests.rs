use super::super::tests::refusal_collection::{fixture as with_sandbox, refusal};
use super::*;
use crate::bridge::push::{Pusher, test_push_key};
use crate::model::net::Reason;
use enclos_protocol::QuestionId;
use enclos_protocol::approval::{Access, AccessKind};
use enclos_protocol::held_task::HeldTask;
use enclos_protocol::question::QuestionDefinition;
use std::sync::mpsc::Receiver;

const OWNER: &str = "owner@example.com";

struct Bridge {
    _dir: tempfile::TempDir,
    hub: Arc<Hub>,
    store: Store,
    jobs: Receiver<Job>,
    sandbox: crate::model::sandbox::SandboxName,
    agent: String,
}

/// A bridge that pushes to a queue, whose person has one phone, away.
fn bridge() -> Bridge {
    let (dir, _engine, sandbox, mut hub, store, phone) = with_sandbox();
    let (pusher, jobs) = Pusher::queued();
    Arc::get_mut(&mut hub).unwrap().push = Some((pusher, "mac".into()));
    store.set_push_token(&phone.id, "token").unwrap();
    store
        .db
        .execute("UPDATE devices SET push_key=?1", [test_push_key()])
        .unwrap();
    let agent = format!("{sandbox}/main");
    store
        .conversation("c-1", sandbox.as_str(), "main", OWNER)
        .unwrap();
    Bridge {
        _dir: dir,
        hub,
        store,
        jobs,
        sandbox,
        agent,
    }
}

impl Bridge {
    fn pass(&self) {
        self.hub.alert_everyone(&self.store);
    }

    /// Lets `seconds` go by for everything the bridge keeps.
    fn later(&self, seconds: i64) {
        for sql in [
            "UPDATE needs_you_alerts SET due=due-?1, live=live-?1",
            "UPDATE needs_you_policy_pings SET at=at-?1",
        ] {
            self.store.db.execute(sql, [seconds]).unwrap();
        }
        self.pass();
    }

    /// The previews pushed since the last call, each done with.
    fn pushed(&self) -> Vec<serde_json::Value> {
        self.jobs
            .try_iter()
            .map(|job| serde_json::from_slice(&job.preview).unwrap())
            .collect()
    }

    fn texts(&self) -> Vec<String> {
        self.pushed()
            .iter()
            .map(|preview| preview["text"].as_str().unwrap().to_owned())
            .collect()
    }

    fn ask(&self, id: &str) {
        self.store
            .ask_question(
                &self.agent,
                &ConversationId::new("c-1").unwrap(),
                &QuestionDefinition {
                    id: QuestionId::new(id).unwrap(),
                    text: format!("Which one, {id}?"),
                    choices: vec!["This".into(), "That".into()],
                    multiple: false,
                    approval: None,
                },
                &format!("m-{id}"),
                Some(OWNER),
            )
            .unwrap();
        self.hub.publish_open_items(&self.store, OWNER);
    }

    fn answered(&self, id: &str) {
        self.store
            .db
            .execute("UPDATE questions SET state='answered' WHERE id=?1", [id])
            .unwrap();
        self.hub.publish_open_items(&self.store, OWNER);
    }

    fn wants(&self, target: &str) {
        let access = Access {
            kind: AccessKind::Network,
            target: target.into(),
            private: false,
        };
        self.hub
            .request_access(&self.store, &self.agent, Some("c-1"), access, "Read it")
            .unwrap();
    }

    fn refused(&self, host: &str) {
        refusal(
            &self.hub,
            &self.sandbox,
            host,
            443,
            Reason::NotAllowed,
            now(),
        );
        self.hub.collect_refusals(&self.store).unwrap();
    }

    fn connect(&self) -> Receiver<ToDevice> {
        let (sender, receiver) = channel();
        self.hub
            .devices
            .lock()
            .unwrap()
            .insert("phone".into(), (OWNER.into(), sender, 1));
        receiver
    }

    fn leave(&self) {
        self.hub.devices.lock().unwrap().clear();
    }

    /// Reports a held task waiting on `waits_on`, with `decision_owner` as
    /// given, or the field absent for `None`.
    fn hold(&self, waits_on: WaitsOn, decision_owner: Option<&str>) {
        let mut task = serde_json::json!({
            "task": "t-1", "title": "Ship it", "reason": "Decision needed",
            "since": now(), "revision": "r1", "resume": "Resume"
        });
        if let Some(owner) = decision_owner {
            task["decision_owner"] = owner.into();
        }
        let mut held: HeldTask = serde_json::from_value(task).unwrap();
        held.waits_on = waits_on;
        self.store
            .report_held_tasks(&self.agent, "c-1", &[held])
            .unwrap();
    }

    /// The agent's source reports again: its snapshot is current, so a
    /// person-owned hold stays eligible (ADR 0096, "its source is current").
    fn still_current(&self) {
        self.hub
            .observe_hold_snapshot_for_test(&self.agent, OWNER, now());
    }
}

#[test]
fn a_question_pings_at_once_then_after_30_minutes_2_hours_and_daily() {
    let b = bridge();
    b.ask("q-1");
    let pushed = b.pushed();
    assert_eq!(pushed.len(), 1);
    assert_eq!(pushed[0]["kind"], "question");
    assert_eq!(pushed[0]["agent"], b.agent);
    assert_eq!(pushed[0]["conversation"], "c-1");
    assert_eq!(pushed[0]["text"], "Needs you: Which one, q-1?");
    for wait in [30 * MINUTE, 120 * MINUTE, DAY, DAY] {
        b.later(wait - 5);
        assert!(b.pushed().is_empty(), "early, {wait}");
        b.later(5);
        let pushed = b.pushed();
        assert_eq!(pushed.len(), 1, "{wait}");
        assert_eq!(pushed[0]["kind"], "needs_you");
        assert!(pushed[0]["agent"].is_string() && pushed[0]["conversation"].is_string());
        assert_eq!(pushed[0]["text"], "Needs you: a request is still waiting");
    }
    b.answered("q-1");
    b.later(2 * DAY);
    assert!(b.pushed().is_empty());
}

#[test]
fn each_question_has_its_ping_and_reminders_are_shared() {
    let b = bridge();
    b.ask("q-1");
    b.ask("q-2");
    assert_eq!(b.pushed().len(), 2);
    b.later(30 * MINUTE);
    assert_eq!(b.texts(), ["Needs you: 2 requests are still waiting"]);
}

#[test]
fn a_device_that_takes_quiet_decisions_gets_the_generic_reminder() {
    let b = bridge();
    b.store.set_quiet_decisions("phone", true).unwrap();
    b.ask("q-1");
    assert_eq!(b.pushed()[0]["kind"], "question");
    b.later(30 * MINUTE);
    assert_eq!(b.pushed()[0]["kind"], "held_decision_reminder");
}

#[test]
fn a_push_under_way_stops_once_answered_dismissed_or_seen() {
    let b = bridge();
    b.ask("q-1");
    let job = b.jobs.try_recv().unwrap();
    let current = job.decision_is_current.as_ref().unwrap();
    assert!(current());
    let phone = b.connect();
    assert!(!current());
    drop(phone);
    b.leave();
    assert!(current());
    b.answered("q-1");
    assert!(!current());
}

#[test]
fn a_restart_neither_loses_nor_repeats_a_ping() {
    let b = bridge();
    b.hub.resume_alerts(&b.store).unwrap();
    b.ask("q-1");
    // Queued, and the bridge stops before it is sent.
    let unsent = b.jobs.try_recv().unwrap();
    b.hub.resume_alerts(&b.store).unwrap();
    b.pass();
    assert_eq!(b.texts(), ["Needs you: Which one, q-1?"]);
    // Sent: another restart repeats nothing, and the reminder keeps its time.
    b.hub.resume_alerts(&b.store).unwrap();
    b.pass();
    assert!(b.pushed().is_empty());
    b.later(30 * MINUTE);
    assert_eq!(b.pushed().len(), 1);
    drop(unsent);
}

#[test]
fn an_upgrade_pings_once_for_everything_that_already_waited() {
    let b = bridge();
    // Asked before the bridge kept any of this.
    for id in ["q-1", "q-2", "q-3"] {
        b.ask(id);
    }
    b.wants("api.example.com");
    b.jobs.try_iter().for_each(drop);
    b.store
        .db
        .execute_batch("DELETE FROM needs_you_alerts; DELETE FROM needs_you_policy_pings;")
        .unwrap();
    b.hub.resume_alerts(&b.store).unwrap();
    b.pass();
    assert!(b.pushed().is_empty());
    b.later(BACKLOG_AFTER);
    assert_eq!(b.texts(), ["Needs you: 4 requests are still waiting"]);
    b.later(BACKLOG_AFTER);
    assert!(b.pushed().is_empty());
}

#[test]
fn an_item_shown_to_a_connection_that_died_is_pushed() {
    let b = bridge();
    let phone = b.connect();
    b.ask("q-1");
    assert!(b.pushed().is_empty());
    b.leave();
    b.pass();
    assert!(b.pushed().is_empty(), "a device that said it left saw it");
    b.hub.unheard(&b.store, OWNER, now() + 1);
    assert!(b.pushed().is_empty(), "heard since it was shown");
    b.hub.unheard(&b.store, OWNER, now() - 60);
    assert_eq!(b.texts(), ["Needs you: Which one, q-1?"]);
    drop(phone);
}

#[test]
fn no_reminder_comes_right_after_the_person_was_connected() {
    let b = bridge();
    b.ask("q-1");
    b.pushed();
    let phone = b.connect();
    b.later(30 * MINUTE);
    b.leave();
    b.pass();
    assert!(b.pushed().is_empty());
    b.later(30 * MINUTE);
    assert_eq!(b.pushed().len(), 1);
    drop(phone);
}

#[test]
fn an_agents_policy_request_pings_at_once_and_a_sandbox_at_most_every_interval() {
    let b = bridge();
    b.wants("one.example.com");
    let pushed = b.pushed();
    assert_eq!(pushed.len(), 1);
    assert_eq!(pushed[0]["kind"], "policy_request");
    assert_eq!(pushed[0]["agent"], b.sandbox.as_str());
    assert!(pushed[0]["conversation"].is_string());
    assert_eq!(pushed[0]["text"], "Needs you: a policy request is waiting");
    b.wants("two.example.com");
    b.wants("three.example.com");
    b.later(POLICY_EVERY - 5);
    assert!(b.pushed().is_empty());
    b.later(5);
    assert_eq!(b.texts(), ["Needs you: 2 policy requests are waiting"]);
}

#[test]
fn proxy_refusals_are_gathered_and_an_agents_request_among_them_is_not_delayed() {
    let b = bridge();
    b.refused("one.example.com");
    b.refused("two.example.com");
    assert!(b.pushed().is_empty());
    b.later(GATHER_REFUSALS);
    assert_eq!(b.texts(), ["Needs you: 2 policy requests are waiting"]);

    let b = bridge();
    b.refused("one.example.com");
    b.wants("one.example.com");
    assert_eq!(b.texts(), ["Needs you: a policy request is waiting"]);
}

#[test]
fn a_policy_request_that_cannot_be_approved_does_not_ping() {
    let b = bridge();
    b.refused("one.example.com");
    // An edit of the policy file waits on the host.
    let file = b.hub.layout.policy_file(b.sandbox.as_str());
    let before = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, before.replace("allowlist", "public")).unwrap();
    b.later(GATHER_REFUSALS);
    assert!(b.pushed().is_empty());
    std::fs::write(&file, before).unwrap();
    b.later(UNAVAILABLE_AGAIN);
    assert_eq!(b.texts(), ["Needs you: a policy request is waiting"]);
}

#[test]
fn an_agents_request_that_cannot_be_approved_is_not_looked_at_each_pass() {
    let b = bridge();
    b.refused("one.example.com");
    let file = b.hub.layout.policy_file(b.sandbox.as_str());
    let before = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, before.replace("allowlist", "public")).unwrap();
    b.wants("one.example.com");
    // Approvable again, but not before its time.
    std::fs::write(&file, before).unwrap();
    b.pass();
    assert!(b.pushed().is_empty());
    b.later(UNAVAILABLE_AGAIN);
    assert_eq!(b.pushed().len(), 1);
}

#[test]
fn a_held_task_missed_by_a_stopped_bridge_pings_and_the_teams_never_does() {
    let b = bridge();
    b.hold(WaitsOn::Team, None);
    b.pass();
    b.later(DAY);
    assert!(b.pushed().is_empty());

    let b = bridge();
    b.hold(WaitsOn::Person, Some("person"));
    b.still_current();
    b.pass();
    assert!(b.pushed().is_empty(), "its report may still be pinging");
    b.still_current();
    b.later(MISSED_HOLD);
    let pushed = b.pushed();
    assert_eq!(pushed.len(), 1);
    assert_eq!(pushed[0]["kind"], "held_task");
    assert_eq!(pushed[0]["text"], "Needs you: Ship it");
    for wait in [30 * MINUTE, 120 * MINUTE] {
        b.still_current();
        b.later(wait);
        let pushed = b.pushed();
        assert_eq!(pushed.len(), 1, "{wait}");
        assert_eq!(pushed[0]["kind"], "needs_you", "{wait}");
        assert_eq!(
            pushed[0]["text"], "Needs you: a request is still waiting",
            "{wait}"
        );
    }
}

#[test]
fn an_unknown_owners_hold_is_neither_pinged_nor_reminded() {
    // The field absent, then explicitly unknown (ADR 0096; protocol.md).
    // `Some("unknown")` guards the store-level reminder filter: the card is
    // reported straight to the store, not shaped like input at the plugin
    // boundary. Its presence is not evidence that unknown-owner behavior
    // regressed.
    for owner in [None, Some("unknown")] {
        let b = bridge();
        b.hold(WaitsOn::Person, owner);
        b.still_current();
        b.pass();
        assert!(b.pushed().is_empty(), "{owner:?}: after its report");
        for wait in [MISSED_HOLD, 30 * MINUTE, 120 * MINUTE, DAY] {
            b.still_current();
            b.later(wait);
            assert!(b.pushed().is_empty(), "{owner:?}: after {wait}");
        }
        // Still in Needs you, just without a ping.
        let open = b.hub.collect_open_items(&b.store, OWNER).unwrap();
        assert!(
            open.iter()
                .any(|item| matches!(item.kind, OpenItemKind::HeldTask) && item.id == "t-1"),
            "{owner:?}: left the open items"
        );
    }
}

#[test]
fn a_host_alert_pings_reminds_and_ends() {
    let b = bridge();
    let raise = |text| b.hub.raise_host_alert(&b.store, "agents", text).unwrap();
    raise("2 agents are down");
    let pushed = b.pushed();
    assert_eq!(pushed.len(), 1);
    assert_eq!(pushed[0]["kind"], "needs_you");
    assert_eq!(pushed[0]["agent"], "enclos");
    assert_eq!(pushed[0]["conversation"], "host:agents");
    assert_eq!(pushed[0]["text"], "Needs you: 2 agents are down");
    raise("3 agents are down");
    assert!(b.pushed().is_empty());
    b.later(30 * MINUTE);
    assert_eq!(b.texts(), ["Needs you: 3 agents are down"]);
    b.hub.clear_host_alert(&b.store, "agents").unwrap();
    b.later(DAY);
    assert!(b.pushed().is_empty());

    // Raised while a phone is connected: once it is not.
    let phone = b.connect();
    raise("An agent is down");
    assert!(b.pushed().is_empty());
    b.leave();
    b.pass();
    assert_eq!(b.pushed().len(), 1);
    drop(phone);
}
