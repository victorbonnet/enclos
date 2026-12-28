use std::cell::Cell;

use enclos::service::ServiceLabel;
use enclos::update::coordinator::PortError;
use enclos::update::coordinator::adapters::restore::{
    ChannelPlugin, Database, RestoreFiles, RestoreJournal, RestoreOutcome, RestorePlan,
    RestorePorts, RestoreRecord, RestoreRefusal, RestoreServices, restore, resume,
};

#[derive(Default)]
struct Counters {
    calls: Cell<usize>,
}

impl RestoreJournal for Counters {
    fn load(&self) -> Result<Option<RestoreRecord>, PortError> {
        self.calls.set(self.calls.get() + 1);
        Ok(None)
    }

    fn save(&self, _: &RestoreRecord) -> Result<(), PortError> {
        self.calls.set(self.calls.get() + 1);
        Err(PortError {
            what: "unexpected journal write".into(),
        })
    }
}

impl RestoreFiles for Counters {
    fn restore_binary(&self) -> Result<(), PortError> {
        self.calls.set(self.calls.get() + 1);
        Ok(())
    }

    fn restore_database(&self, _: Database) -> Result<(), PortError> {
        self.calls.set(self.calls.get() + 1);
        Ok(())
    }

    fn restore_channel_plugin(&self, _: &ChannelPlugin) -> Result<(), PortError> {
        self.calls.set(self.calls.get() + 1);
        Ok(())
    }
}

impl RestoreServices for Counters {
    fn stop(&self, _: &ServiceLabel) -> Result<(), PortError> {
        self.calls.set(self.calls.get() + 1);
        Ok(())
    }

    fn is_running(&self, _: &ServiceLabel) -> Result<bool, PortError> {
        self.calls.set(self.calls.get() + 1);
        Ok(false)
    }

    fn start(&self, _: &ServiceLabel) -> Result<(), PortError> {
        self.calls.set(self.calls.get() + 1);
        Ok(())
    }
}

#[test]
fn production_library_restore_entries_refuse_before_touching_any_port() {
    let journal = Counters::default();
    let files = Counters::default();
    let services = Counters::default();
    let ports = || RestorePorts {
        journal: &journal,
        files: &files,
        services: &services,
    };
    let plan = RestorePlan {
        started: vec![],
        pre_start: vec![],
        copies_complete: true,
        channel_plugins: vec![],
    };
    let expected = RestoreOutcome::Refused(RestoreRefusal::WritersNotExcluded);

    assert_eq!(restore(&plan, ports()), expected);
    assert_eq!(resume(ports()), expected);
    assert_eq!(journal.calls.get(), 0);
    assert_eq!(files.calls.get(), 0);
    assert_eq!(services.calls.get(), 0);
}

#[test]
fn production_library_refuses_invalid_plan_before_touching_any_port() {
    let journal = Counters::default();
    let files = Counters::default();
    let services = Counters::default();
    let ports = RestorePorts {
        journal: &journal,
        files: &files,
        services: &services,
    };
    let invalid = RestorePlan {
        started: vec![],
        pre_start: vec![ServiceLabel::parse("enclos.home.bridge").unwrap()],
        copies_complete: false,
        channel_plugins: vec![ChannelPlugin {
            sandbox: "sandbox".into(),
            agent: "agent".into(),
        }],
    };

    assert!(matches!(
        restore(&invalid, ports),
        RestoreOutcome::Refused(RestoreRefusal::PlanInvalid { .. })
    ));
    assert_eq!(journal.calls.get(), 0);
    assert_eq!(files.calls.get(), 0);
    assert_eq!(services.calls.get(), 0);
}
