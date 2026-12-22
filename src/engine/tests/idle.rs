//! Work an agent's runtime reports, for the tests of what waits for it.

use crate::bridge::store::{Store, hold_live};
use crate::engine::Engine;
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
        AtWork {
            _bridge: hold_live(&store).unwrap(),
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
