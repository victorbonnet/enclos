//! A policy change approved from the phone waits for running work (ADR
//! 0097), unless it takes an access away.

use std::rc::Rc;

use enclos_protocol::approval::{Access, AccessKind};
use enclos_protocol::policy::PolicyChange;

use super::idle::AtWork;
use super::pending::{running, with_services, writes};
use super::*;
use crate::engine::{AccessStands, ChangeOutcome, WaitEnd};
use crate::model::sandbox::SandboxName;
use crate::service::fake::FakeServices;

/// A session that runs under the rules of sandbox `name`, and a task that
/// an app bridge says one of its agents works on.
pub(crate) struct BusySandbox {
    work: AtWork,
    _session: super::sandbox::Sleeping,
}

impl BusySandbox {
    pub(crate) fn new(engine: &Engine, name: &SandboxName) -> BusySandbox {
        let (session, _) = running(engine, name);
        BusySandbox {
            work: AtWork::on(engine, &format!("{name}/main"), "t_1"),
            _session: session,
        }
    }

    pub(crate) fn ends(&self) {
        self.work.ends();
    }
}

struct Running {
    dir: TempDir,
    engine: Engine,
    fake: Rc<FakeServices>,
    name: SandboxName,
    _session: super::sandbox::Sleeping,
}

/// A started sandbox `home` with a session under its policy.
fn started() -> Running {
    let (dir, engine, fake, name) = with_services();
    let (session, _) = running(&engine, &name);
    Running {
        dir,
        engine,
        fake,
        name,
        _session: session,
    }
}

impl Running {
    fn folder(&self, folder: &str) -> Access {
        let work = self.dir.path().join(folder);
        std::fs::create_dir_all(&work).unwrap();
        Access {
            kind: AccessKind::Write,
            target: crate::policy::paths::real_path(&work).display().to_string(),
            private: false,
        }
    }

    fn approve(&self, access: &Access) -> ChangeOutcome {
        let plan = self.engine.access_plan(&self.name, access).unwrap();
        self.engine
            .approve_access(&alice(), &self.name, access, &plan.revision)
            .unwrap()
            .outcome
    }

    fn edit(&self, field: &str, before: Option<&str>, after: Option<&str>) -> ChangeOutcome {
        let change = PolicyChange {
            field: field.into(),
            before: before.map(str::to_owned),
            after: after.map(str::to_owned),
        };
        let base = self.engine.mobile_policy(&self.name).unwrap().base;
        let shown = self
            .engine
            .mobile_policy_preview(&self.name, &base, &change)
            .unwrap();
        self.engine
            .mobile_policy_apply(&alice(), &self.name, &base, &shown.revision, &change)
            .unwrap()
            .outcome
    }

    fn stands(&self, access: &Access) -> AccessStands {
        self.engine
            .access_stands(&self.name, access, &access.target)
            .unwrap()
    }

    fn stopped(&self) -> usize {
        self.fake.stopped.borrow().len()
    }

    /// As a bridge that started again: nothing kept in memory.
    fn tick(&self) -> Option<WaitEnd> {
        self.engine.apply_waiting_policy(&self.name).unwrap()
    }

    fn change_mark(&self, change: impl Fn(&mut serde_json::Value)) {
        let file = self
            .engine
            .layout
            .policy_file("home")
            .with_file_name("policy.wait.json");
        let mut mark = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        change(&mut mark);
        std::fs::write(&file, mark.to_string()).unwrap();
    }

    fn versions(&self) -> usize {
        self.engine
            .policy_history(&self.name)
            .unwrap()
            .versions
            .len()
    }
}

#[test]
fn an_approval_waits_for_the_running_task_and_applies_once() {
    let home = started();
    let work = AtWork::on(&home.engine, "home/engineer", "t_1");
    let (first, second) = (home.folder("first"), home.folder("second"));
    assert!(matches!(home.approve(&first), ChangeOutcome::Pending(_)));
    assert_eq!(home.stopped(), 0, "the task was cut");
    assert!(matches!(home.stands(&first), AccessStands::Waits(_)));
    assert!(!writes(&home.engine, &home.name, &first.target));
    assert_eq!(home.tick(), None);
    // The phone sees it as waiting, not in force.
    let state = home.engine.mobile_policy(&home.name).unwrap();
    assert!(state.editable);
    let reason = state.reason.unwrap();
    assert!(
        reason.contains("not in force yet") && reason.contains("task t_1"),
        "{reason}"
    );
    let shown = state.fields.iter().find(|f| f.key == "write").unwrap();
    let entry = shown.values.iter().find(|v| v.value == first.target);
    assert_eq!(entry.unwrap().source, "Approved, waits for running work");

    // Another approval joins it; a destination is in force at once.
    assert!(matches!(home.approve(&second), ChangeOutcome::Pending(_)));
    let site = Access {
        kind: AccessKind::Network,
        target: "api.example.com".into(),
        private: false,
    };
    home.approve(&site);
    assert_eq!(home.stands(&site), AccessStands::InForce);
    // Taken away again at once, while the others go on waiting.
    home.edit("allow", Some("api.example.com"), None);
    assert_eq!(home.stands(&site), AccessStands::Neither);
    assert!(matches!(home.stands(&first), AccessStands::Waits(_)));
    assert!(matches!(home.stands(&second), AccessStands::Waits(_)));
    assert_eq!(home.stopped(), 0, "the task was cut");

    let before = home.versions();
    work.ends();
    assert_eq!(home.tick(), Some(WaitEnd::Applied));
    assert_eq!(home.stands(&first), AccessStands::InForce);
    assert_eq!(home.stands(&second), AccessStands::InForce);
    assert!(home.engine.has_services(&home.name).unwrap());
    assert_eq!(home.versions(), before + 1);
    assert_eq!(home.tick(), None);
    assert_eq!(home.versions(), before + 1);
}

#[test]
fn an_approval_applies_at_its_bound_and_the_audit_log_names_the_task() {
    let home = started();
    let _work = AtWork::on(&home.engine, "home/engineer", "t_1");
    let access = home.folder("work");
    home.approve(&access);
    home.change_mark(|m| m["until"] = m["since"].clone());
    assert_eq!(home.tick(), Some(WaitEnd::Applied));
    assert_eq!(home.stands(&access), AccessStands::InForce);
    let entry = home
        .engine
        .audit(None)
        .unwrap()
        .into_iter()
        .find(|e| e.intent.command == "policy wait end")
        .unwrap();
    assert_eq!(entry.intent.by, alice());
    let message = entry.finished.unwrap().outcome.message;
    assert!(
        message.contains("the wait is over") && message.contains("home/engineer (task t_1)"),
        "{message}"
    );
}

#[test]
fn a_change_that_takes_access_away_restarts_at_once() {
    let home = started();
    let (old, new) = (home.folder("old"), home.folder("new"));
    home.approve(&old);
    let (session, _) = running(&home.engine, &home.name);
    let _work = AtWork::on(&home.engine, "home/engineer", "t_1");
    // Even while a change that only widens waits, which goes along.
    home.approve(&new);
    assert!(matches!(home.stands(&new), AccessStands::Waits(_)));
    let stopped = home.stopped();
    let outcome = home.edit("write", Some(&old.target), None);
    assert!(
        matches!(outcome, ChangeOutcome::Restarted(_)),
        "{outcome:?}"
    );
    assert!(home.stopped() > stopped);
    assert_eq!(home.stands(&old), AccessStands::Neither);
    assert_eq!(home.stands(&new), AccessStands::InForce);
    assert_eq!(home.tick(), None);
    drop(session);
    // So is one that swaps a path for another.
    let _session = running(&home.engine, &home.name);
    let outcome = home.edit("write", Some(&new.target), Some(&old.target));
    assert!(
        matches!(outcome, ChangeOutcome::Restarted(_)),
        "{outcome:?}"
    );
}

#[test]
fn a_waiting_approval_can_be_taken_back() {
    let home = started();
    let _work = AtWork::on(&home.engine, "home/engineer", "t_1");
    let access = home.folder("work");
    home.approve(&access);
    home.edit("write", Some(&access.target), None);
    assert_eq!(home.stands(&access), AccessStands::Neither);
    assert!(home.engine.policy(&home.name).unwrap().pending.is_none());
    assert_eq!((home.tick(), home.stopped()), (None, 0));
}

#[test]
fn a_change_discarded_on_the_host_no_longer_waits_even_made_pending_again() {
    let home = started();
    let work = AtWork::on(&home.engine, "home/engineer", "t_1");
    let access = home.folder("work");
    home.approve(&access);
    let after = home.engine.layout.read_policy("home").unwrap();
    done(
        home.engine
            .policy_discard(&alice(), &home.name, Confirm::Yes)
            .unwrap(),
    );
    assert_eq!(home.stands(&access), AccessStands::Neither);
    let before = home.engine.layout.read_policy("home").unwrap();
    done(
        home.engine
            .policy_edit(&alice(), &home.name, &before, &after, Confirm::Ask)
            .unwrap(),
    );
    work.ends();
    assert_eq!(home.tick(), Some(WaitEnd::Overtaken));
    assert_eq!((home.tick(), home.stopped()), (None, 0));
    assert!(!writes(&home.engine, &home.name, &access.target));
}

/// Each place a bridge can stop at: the next one neither loses the change
/// nor applies it twice, and leaves the services running.
#[test]
fn a_bridge_that_stopped_anywhere_finishes_the_change_once() {
    // Before the mark knew when the pending policy was saved.
    let home = started();
    let work = AtWork::on(&home.engine, "home/engineer", "t_1");
    let access = home.folder("work");
    home.approve(&access);
    home.change_mark(|m| m["saved"] = serde_json::Value::Null);
    assert!(matches!(home.stands(&access), AccessStands::Waits(_)));
    // With the sandbox stopped and the policy not yet in force.
    home.change_mark(|m| m["restarting"] = true.into());
    done(
        home.engine
            .stop_sandbox(&alice(), &home.name, Confirm::Yes)
            .unwrap(),
    );
    let before = home.versions();
    assert_eq!(home.tick(), Some(WaitEnd::Applied));
    assert_eq!(home.stands(&access), AccessStands::InForce);
    assert!(home.engine.has_services(&home.name).unwrap());
    assert_eq!((home.tick(), home.versions()), (None, before + 1));
    drop(work);

    // With the policy in force and the services not started again.
    let home = started();
    let _work = AtWork::on(&home.engine, "home/engineer", "t_1");
    let access = home.folder("work");
    home.approve(&access);
    home.change_mark(|m| m["restarting"] = true.into());
    let mark = home
        .engine
        .layout
        .policy_file("home")
        .with_file_name("policy.wait.json");
    let kept = std::fs::read(&mark).unwrap();
    done(
        home.engine
            .stop_sandbox(&alice(), &home.name, Confirm::Yes)
            .unwrap(),
    );
    done(
        home.engine
            .policy_apply(&alice(), &home.name, Confirm::Yes)
            .unwrap(),
    );
    std::fs::write(&mark, kept).unwrap();
    let before = home.versions();
    assert!(!home.engine.has_services(&home.name).unwrap());
    assert_eq!(home.tick(), Some(WaitEnd::Applied));
    assert!(home.engine.has_services(&home.name).unwrap());
    assert_eq!((home.tick(), home.versions()), (None, before));
}

#[test]
fn policy_apply_asks_before_it_cuts_running_work() {
    let (dir, engine, _fake, name) = with_services();
    let home = {
        let (session, id) = running(&engine, &name);
        // Only a service runs, which `policy apply` alone never asked for.
        let lock = engine.state.lock().unwrap();
        engine.state.end_session(&lock, id).unwrap();
        drop(lock);
        let mut service = super::sandbox::session_of(&engine, &name, session.process());
        service.compiled = Some("/compiled/at-launch.sb".into());
        service.kind = crate::model::session::SessionKind::Service;
        service.service = Some("gateway".into());
        super::sandbox::put(&engine, &service);
        Running {
            dir,
            engine,
            fake: _fake,
            name,
            _session: session,
        }
    };
    let work = AtWork::on(&home.engine, "home/engineer", "t_1");
    home.approve(&home.folder("work"));
    let err = home
        .engine
        .policy_apply(&alice(), &home.name, Confirm::Ask)
        .unwrap_err();
    assert!(matches!(err, Error::NeedsConfirmation { .. }), "{err}");
    assert!(err.to_string().contains("task t_1"), "{err}");
    assert_eq!(home.stopped(), 0);
    work.ends();
    done(
        home.engine
            .policy_apply(&alice(), &home.name, Confirm::Ask)
            .unwrap(),
    );
    assert!(home.stopped() > 0);
}

/// A device's change made while the bridge restarts the sandbox into an
/// earlier one: the services run again, and the later change waits.
#[test]
fn a_change_made_during_the_restart_is_not_lost() {
    let home = started();
    let work = AtWork::on(&home.engine, "home/engineer", "t_1");
    let (first, second) = (home.folder("first"), home.folder("second"));
    home.approve(&first);
    home.change_mark(|m| m["restarting"] = true.into());
    done(
        home.engine
            .stop_sandbox(&alice(), &home.name, Confirm::Yes)
            .unwrap(),
    );
    let _session = running(&home.engine, &home.name);
    home.approve(&second);
    assert!(matches!(home.stands(&first), AccessStands::Waits(_)));
    assert!(matches!(home.stands(&second), AccessStands::Waits(_)));
    work.ends();
    assert_eq!(home.tick(), Some(WaitEnd::Applied));
    assert_eq!(home.stands(&second), AccessStands::InForce);
    assert!(home.engine.has_services(&home.name).unwrap());
}
