use super::*;
use enclos_protocol::feature_progress::{Availability, Snapshot};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) const FRESH_FOR: Duration = Duration::from_secs(45);

struct Report {
    person: String,
    generation: u64,
    received: Instant,
    snapshot: Snapshot,
}

#[derive(Default)]
pub(super) struct Projection {
    progress: HashMap<String, Report>,
    pub(super) hold_observations: HashMap<String, (String, super::held_tasks::HoldObservation)>,
}

impl Projection {
    pub(super) fn remove_sources(&mut self, agents: &[String]) {
        self.progress.retain(|agent, _| !agents.contains(agent));
        self.hold_observations
            .retain(|agent, _| !agents.contains(agent));
    }
}

impl Hub {
    fn allows_projection(&self, store: &Store, device: &Device, person: &str, agent: &str) -> bool {
        self.host_authority(store, device, person).is_ok()
            && self.serves(agent)
            && store.home_of(agent).is_ok_and(|home| home.is_some())
    }

    pub(super) fn held_task_status(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        of: MessageId,
        agent: String,
    ) -> ToDevice {
        if !self.allows_projection(store, device, person, &agent) {
            return unavailable_agent(of);
        }
        let plugins = self.plugins.lock().expect("not poisoned");
        let plugin = plugins.get(&agent);
        let has =
            |capability| plugin.is_some_and(|plugin| plugin.capabilities.contains(&capability));
        let reports = has(Capability::HeldTaskDecisions);
        let (availability, observed_at, truncated) = if plugin.is_some() && !reports {
            (Availability::Unsupported, None, false)
        } else {
            self.hold_snapshot_status(&agent, person)
        };
        ToDevice::HeldTaskStatus {
            of,
            agent,
            availability,
            observed_at,
            truncated,
            episodes: reports && has(Capability::HoldEpisodes),
            reminders: reports && has(Capability::HoldEpisodes) && has(Capability::HoldReminders),
            resume: false,
            answer_forms: if availability == Availability::Current
                && reports
                && has(Capability::HoldEpisodes)
            {
                use enclos_protocol::held_task::HoldAnswerForm;
                [
                    HoldAnswerForm::Choice,
                    HoldAnswerForm::Text,
                    HoldAnswerForm::Agent,
                ]
                .into_iter()
                .filter(|form| form.capability().is_some_and(has))
                .collect()
            } else {
                vec![]
            },
        }
    }

    pub(super) fn report_feature_progress(
        &self,
        agent: &str,
        generation: u64,
        snapshot: Snapshot,
    ) -> Result<(), (ErrorCode, String)> {
        let snapshot = snapshot.normalized().ok_or((
            ErrorCode::BadMessage,
            "Invalid feature progress snapshot.".into(),
        ))?;
        if report_age(snapshot.observed_at).is_none() {
            return Err((
                ErrorCode::BadMessage,
                "Feature observation time is invalid.".into(),
            ));
        }
        let person = self.known_host().ok_or((
            ErrorCode::NotAllowed,
            "Feature progress requires a host's person.".into(),
        ))?;
        // Hold the connection registry through insertion so an old reader
        // cannot replace a report after its successor has connected.
        let plugins = self.plugins.lock().expect("not poisoned");
        if !self.serves(agent)
            || !plugins.get(agent).is_some_and(|plugin| {
                plugin.generation == generation
                    && plugin.capabilities.contains(&Capability::FeatureProgress)
            })
        {
            return Err((
                ErrorCode::Unsupported,
                "Feature progress is unavailable.".into(),
            ));
        }
        let response = ToDevice::FeatureProgress {
            of: MessageId::new("00000000-0000-0000-0000-000000000000").expect("valid id"),
            agent: agent.to_owned(),
            availability: Availability::Current,
            snapshot: Some(snapshot.clone()),
        };
        if !fits_device(&response) {
            return Err((
                ErrorCode::BadMessage,
                "Feature progress exceeds the frame limit.".into(),
            ));
        }
        let agents = self.agents();
        let mut projection = self.decision_projection.lock().expect("not poisoned");
        projection
            .progress
            .retain(|name, _| agents.iter().any(|entry| &entry.name == name));
        if projection.progress.get(agent).is_some_and(|previous| {
            snapshot.revision < previous.snapshot.revision
                || (snapshot.revision == previous.snapshot.revision
                    && snapshot != previous.snapshot)
                || snapshot.observed_at < previous.snapshot.observed_at
        }) {
            return Err((ErrorCode::Conflict, "Feature progress has changed.".into()));
        }
        projection.progress.insert(
            agent.to_owned(),
            Report {
                person,
                generation,
                received: Instant::now(),
                snapshot,
            },
        );
        Ok(())
    }

    pub(super) fn feature_progress(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        of: MessageId,
        agent: String,
    ) -> ToDevice {
        if !self.allows_projection(store, device, person, &agent) {
            return unavailable_agent(of);
        }
        let plugins = self.plugins.lock().expect("not poisoned");
        let projection = self.decision_projection.lock().expect("not poisoned");
        let report = projection
            .progress
            .get(&agent)
            .filter(|report| report.person == person);
        let (availability, snapshot) = match (plugins.get(&agent), report) {
            (Some(plugin), _) if !plugin.capabilities.contains(&Capability::FeatureProgress) => {
                (Availability::Unsupported, None)
            }
            (Some(plugin), Some(report))
                if report.generation == plugin.generation
                    && report.received.elapsed() < FRESH_FOR
                    && report_age(report.snapshot.observed_at)
                        .is_some_and(|age| age < FRESH_FOR) =>
            {
                (Availability::Current, Some(report.snapshot.clone()))
            }
            (_, Some(report)) => (Availability::Stale, Some(report.snapshot.clone())),
            _ => (Availability::Unknown, None),
        };
        ToDevice::FeatureProgress {
            of,
            agent,
            availability,
            snapshot,
        }
    }
}

fn unavailable_agent(of: MessageId) -> ToDevice {
    ToDevice::Error(ErrorBody {
        of: Some(of),
        code: ErrorCode::NotFound,
        message: "No such agent.".into(),
    })
}

pub(super) fn report_age(observed_at: i64) -> Option<Duration> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    now.checked_sub(u64::try_from(observed_at).ok()?)
        .map(Duration::from_secs)
}
