//! Work an agent's runtime reports, for the tests of what waits for it.

use crate::bridge::store::{Store, hold_live};
use crate::engine::{Engine, Work};
use crate::layout::Layout;
use enclos_protocol::task::{Activity, Doing};

/// An app bridge that runs and says `agent` runs a task.
pub(super) struct AtWork {
    store: std::path::PathBuf,
    agent: String,
    _bridge: std::fs::File,
}

impl AtWork {
    pub(super) fn on(engine: &Engine, agent: &str, task: &str) -> AtWork {
        let store = engine.layout.app_store();
        let activity = Activity {
            doing: vec![Doing::Task { task: task.into() }],
            since: 1,
        };
        Store::open(&store)
            .unwrap()
            .set_activity(agent, &activity)
            .unwrap();
        let bridge = hold_live(&store).unwrap();
        // It has run for a while: what it does not report does not run.
        bridge
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(300))
            .unwrap();
        AtWork {
            _bridge: bridge,
            store,
            agent: agent.into(),
        }
    }

    pub(super) fn ends(&self) {
        Store::open(&self.store)
            .unwrap()
            .set_activity(&self.agent, &Activity::default())
            .unwrap();
    }
}

#[test]
fn work_is_idle_only_when_a_bridge_that_heard_the_agents_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let layout = Layout::at(dir.path().join("enclos"));
    std::fs::create_dir_all(layout.data()).unwrap();
    let engine = Engine::open(layout, crate::state::Wait::Command);
    let name = "home".parse().unwrap();
    assert_eq!(engine.work_now(&name), Work::NotReported);
    let work = AtWork::on(&engine, "home/engineer", "t_1");
    let told = engine.work_now(&name).told();
    assert_eq!(told, "running work: home/engineer (task t_1)");
    assert_eq!(engine.work_now(&"other".parse().unwrap()), Work::Idle);
    work.ends();
    assert_eq!(engine.work_now(&name), Work::Idle);
    // Just started: no agent said anything yet.
    let started = hold_live(&engine.layout.app_store()).unwrap();
    assert!(matches!(engine.work_now(&name), Work::Unknown(_)));
    drop((started, work));
    // Stopped, or a store that does not read.
    assert!(matches!(engine.work_now(&name), Work::Unknown(_)));
    let store = engine.layout.app_store();
    std::fs::write(&store, "not a database").unwrap();
    let _bridge = hold_live(&store).unwrap();
    assert!(matches!(engine.work_now(&name), Work::Unknown(_)));
}
