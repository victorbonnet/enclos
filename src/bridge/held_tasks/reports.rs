use super::*;

impl Hub {
    /// An agent's channel connected on `connection`. One without
    /// `held_tasks` can neither report nor resume: its held cards expire,
    /// now or, should that fail, at the next sweep.
    pub(in crate::bridge::server) fn held_task_connected(
        &self,
        store: Option<&Store>,
        agent: &str,
        connection: &str,
        capabilities: &[Capability],
    ) {
        let reports = capabilities.contains(&Capability::HeldTasks);
        {
            let admission = self.held_task_admission(agent);
            let _fence = admission.lock().unwrap_or_else(crate::bridge::poisoned);
            let mut requests = self
                .held_tasks
                .lock()
                .unwrap_or_else(crate::bridge::poisoned);
            requests.connections.insert(agent.into(), connection.into());
            self.stale_hold_snapshot(&mut requests, agent);
            // Owed expiries are kept under the ordering lock a
            // `held_tasks.sync.v1` cut reads them under.
            let mut order = self
                .held_sync_order
                .lock()
                .unwrap_or_else(crate::bridge::poisoned);
            if reports {
                order.expiring.remove(agent);
            } else {
                order.expiring.insert(agent.into());
            }
        }
        if reports {
            return;
        }
        match store {
            Some(store) => self.expire_held(store, agent),
            None => eprintln!(
                "enclos app: {agent}'s held tasks expire once the bridge's database opens"
            ),
        }
    }

    /// Expires `agent`'s held cards, and stops trying once that worked.
    pub(super) fn expire_held(&self, store: &Store, agent: &str) {
        let agent_served = self.serves(agent);
        let mut order = self
            .held_sync_order
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        match store.expire_held_tasks(agent) {
            Ok(changes) => {
                // Owed no longer, in the write's own critical section.
                order.expiring.remove(agent);
                self.publish_held_ordered(store, changes, order, agent_served);
            }
            Err(e) => {
                drop(order);
                eprintln!("enclos app: {agent}'s held tasks could not expire yet: {e}");
            }
        }
    }

    /// Look up the fence under the shared lock, then let that lock go.
    /// Callers may take the shared lock inside the fence, in that order.
    pub(super) fn held_task_admission(&self, agent: &str) -> Arc<Mutex<()>> {
        let mut requests = self
            .held_tasks
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        requests
            .admissions
            .retain(|_, lock| lock.strong_count() > 0);
        let entry = requests.admissions.entry(agent.to_owned()).or_default();
        if let Some(admission) = entry.upgrade() {
            return admission;
        }
        let admission = Arc::new(Mutex::new(()));
        *entry = Arc::downgrade(&admission);
        admission
    }

    /// A plugin's `held_tasks`: every task its runtime holds now. Checked
    /// and cut by the bridge, stored as cards in the agent's Home, and the
    /// changes sent to the Home owner's devices. `Err` with the code to
    /// answer; nothing is stored then.
    pub(in crate::bridge::server) fn held_tasks_report(
        &self,
        store: &Store,
        agent: &str,
        tasks: Vec<HeldTask>,
    ) -> Result<(), (ErrorCode, String)> {
        self.store_held_report(store, agent, tasks, None)
    }

    pub(in crate::bridge::server) fn held_task_snapshot(
        self: &Arc<Self>,
        store: &Store,
        agent: &str,
        connection: &str,
        generation: u64,
        snapshot: enclos_protocol::held_task::HoldSnapshot,
    ) -> Result<(), (ErrorCode, String)> {
        use enclos_protocol::held_task::HoldSnapshot;
        let HoldSnapshot {
            revision,
            observed_at,
            truncated,
            tasks,
        } = snapshot;
        let observation = HoldObservation {
            revision,
            observed_at,
            received_at: std::time::Instant::now(),
            invalidated: false,
            truncated,
        };
        if revision == 0 || !observation.current() {
            return Err((
                ErrorCode::BadMessage,
                "Decision snapshot is out of date.".into(),
            ));
        }
        self.store_held_report(
            store,
            agent,
            tasks,
            Some(SnapshotReport {
                hub: self,
                connection,
                generation,
                observation,
            }),
        )
    }

    fn store_held_report(
        &self,
        store: &Store,
        agent: &str,
        mut tasks: Vec<HeldTask>,
        source: Option<SnapshotReport<'_>>,
    ) -> Result<(), (ErrorCode, String)> {
        let announced = self
            .plugins
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .get(agent)
            .is_some_and(|plugin| {
                plugin.capabilities.contains(&Capability::HeldTasks)
                    && plugin.capabilities.contains(&Capability::HeldTaskDecisions)
                        == source.is_some()
            });
        if !announced {
            return Err((
                ErrorCode::Unsupported,
                "Held tasks need the held_tasks capability in the plugin's hello.".into(),
            ));
        }
        if source.is_none() {
            for task in &mut tasks {
                task.decision_owner = None;
                task.episode = None;
            }
        }

        let mut tasks = accept(tasks).map_err(|why| (ErrorCode::BadMessage, why))?;
        let internal = |e: rusqlite::Error| {
            eprintln!("enclos app: {agent}'s held tasks could not be stored: {e}");
            (
                ErrorCode::Internal,
                "The bridge could not store the held tasks.".to_owned(),
            )
        };
        // Forgotten (ADR 0067): no Home to hold a card until it is set up again.
        let home = store.home_of(agent).map_err(internal)?.ok_or_else(|| {
            (
                ErrorCode::NotAllowed,
                "This agent was forgotten on the host and has no Home.".to_owned(),
            )
        })?;
        let host = store.host_person().map_err(internal)?;
        // A Home not made would hide the cards from every device.
        store
            .ensure_home(agent, host.as_deref().unwrap_or(""), host.is_some())
            .map_err(internal)?;
        let admission = self.held_task_admission(agent);
        #[cfg(test)]
        if matches!(
            admission.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ) && let Some(waiting) = self
            .held_tasks
            .lock()
            .unwrap()
            .report_waiting_for_admission
            .take()
        {
            let _ = waiting.send(());
        }
        let fence = admission.lock().unwrap_or_else(crate::bridge::poisoned);
        self.record_unrecorded(store, Some(agent));
        // Recheck after waiting for dispatch. Keep projection and reminder
        // state ordered with the card write and connection changes.
        let mut requests = self
            .held_tasks
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        // Keep the authenticated generation pinned until the projection
        // commits. Publication uses this admission, even after a new hello.
        let plugins = source.map(|_| self.plugins.lock().unwrap_or_else(crate::bridge::poisoned));
        if let Some(SnapshotReport {
            connection,
            generation,
            observation,
            ..
        }) = source
            && (!observation.current()
                || plugins
                    .as_ref()
                    .and_then(|plugins| plugins.get(agent))
                    .is_none_or(|plugin| plugin.generation != generation)
                || requests
                    .connections
                    .get(agent)
                    .is_none_or(|current| current != connection)
                || requests.observations.get(agent).is_some_and(|prior| {
                    observation.revision <= prior.revision
                        || observation.observed_at < prior.observed_at
                }))
        {
            return Err((
                ErrorCode::Conflict,
                "Decision snapshot was superseded.".into(),
            ));
        }
        let agents = source.map(|_| self.agents.read().unwrap_or_else(crate::bridge::poisoned));
        let mut invalid_episodes = HashSet::new();
        let mut alert_observation = None;
        let source_key;
        let mut alert = None;
        if let Some(SnapshotReport { observation, .. }) = source {
            let plugin = plugins
                .as_ref()
                .and_then(|plugins| plugins.get(agent))
                .filter(|plugin| {
                    plugin.capabilities.contains(&Capability::HeldTasks)
                        && plugin.capabilities.contains(&Capability::HeldTaskDecisions)
                        && (!observation.truncated
                            || plugin
                                .capabilities
                                .contains(&Capability::HoldSnapshotLimits))
                })
                .filter(|plugin| {
                    plugin.endpoint.as_ref().is_some_and(|endpoint| {
                        agents
                            .as_ref()
                            .is_some_and(|agents| agents.contains(endpoint))
                    })
                })
                .ok_or((
                    ErrorCode::Unsupported,
                    "Decision snapshots are unavailable.".into(),
                ))?;
            let endpoint = plugin.endpoint.as_ref().expect("checked above");
            let mut identity = Sha256::new();
            for component in [
                endpoint.socket.as_os_str().as_encoded_bytes(),
                endpoint.runtime.as_bytes(),
                endpoint.token.as_bytes(),
            ] {
                identity.update((component.len() as u64).to_le_bytes());
                identity.update(component);
            }
            source_key = identity
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let episodes = plugin.capabilities.contains(&Capability::HoldEpisodes);
            let reminders = episodes && plugin.capabilities.contains(&Capability::HoldReminders);
            for task in &mut tasks {
                use enclos_protocol::held_task::{DecisionOwner, WaitsOn};
                let owner = task.decision_owner.unwrap_or(DecisionOwner::Unknown);
                task.decision_owner = Some(owner);
                task.waits_on = match owner {
                    DecisionOwner::Person => WaitsOn::Person,
                    DecisionOwner::Team => WaitsOn::Team,
                    DecisionOwner::Unknown => WaitsOn::Unknown,
                };
                task.episode = task
                    .episode
                    .take()
                    .and_then(|episode| {
                        // One sent but unreadable is invalid, not omitted.
                        let valid = episode.as_ref().is_ok_and(|episode| {
                            (1..=observation.observed_at).contains(&episode.started_at)
                                && !enclos_protocol::visible::has_hidden(episode.id.as_str(), false)
                        });
                        if !valid {
                            invalid_episodes.insert(task.task.clone());
                        }
                        episode.ok().filter(|_| episodes && valid)
                    })
                    .map(|mut episode| {
                        episode.reminder_eligible &= reminders && owner == DecisionOwner::Person;
                        Ok(episode)
                    });
            }
            let continuing = requests.observations.get(agent).is_some_and(|prior| {
                !prior.truncated && !observation.truncated && continuous(*prior, observation)
            });
            let observation_token = requests
                .alert_observations
                .get(agent)
                .filter(|(person, _)| continuing && person == &host)
                .map(|(_, token)| token.clone())
                .map_or_else(crate::ids::new_id, Ok)
                .map_err(|_| {
                    (
                        ErrorCode::Internal,
                        "Could not track the hold observation.".into(),
                    )
                })?;
            let token = alert_observation.insert(observation_token);
            alert = Some(HeldAlertAdmission {
                reminders,
                observation: token,
                source: &source_key,
                person: host.as_deref(),
                invalid_episodes: Some(&invalid_episodes),
            });
        }
        let agent_served = agents.is_some() || self.serves(agent);
        let order = self
            .held_sync_order
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        let changes = store
            .project_held_report(
                agent,
                &home,
                &tasks,
                source.is_some_and(|source| source.observation.truncated),
                alert,
            )
            .map_err(internal)?;
        drop(agents);
        drop(plugins);
        let mut refreshed = false;
        if let Some(SnapshotReport { observation, .. }) = source {
            if let Some(token) = alert_observation {
                requests
                    .alert_observations
                    .insert(agent.to_owned(), (host.clone(), token));
            }
            let previous = requests.observations.get(agent).copied();
            refreshed = !previous
                .is_some_and(|prior| prior.current() && prior.truncated == observation.truncated);
            let mut candidates = requests
                .reminder_candidates
                .remove(agent)
                .unwrap_or_default();
            if !previous.is_some_and(|prior| continuous(prior, observation)) {
                candidates.clear();
            }
            let candidates = tasks
                .iter()
                .filter_map(|task| {
                    let recipient = host.as_ref()?;
                    let episode = task.episode().filter(|episode| episode.reminder_eligible)?;
                    let task = task.task.as_str();
                    let first_seen = candidates
                        .remove(task)
                        .filter(|candidate| {
                            candidate.episode == *episode && candidate.recipient == *recipient
                        })
                        .map_or(observation.received_at, |candidate| candidate.first_seen);
                    Some((
                        task.to_owned(),
                        ReminderCandidate {
                            episode: episode.clone(),
                            first_seen,
                            recipient: recipient.clone(),
                        },
                    ))
                })
                .collect();
            requests
                .reminder_candidates
                .insert(agent.to_owned(), candidates);
            requests.observations.insert(agent.to_owned(), observation);
            if let Some(person) = &host {
                self.decision_projection
                    .lock()
                    .unwrap_or_else(crate::bridge::poisoned)
                    .hold_observations
                    .insert(agent.to_owned(), (person.clone(), observation));
            }
        }
        drop(requests);
        drop(fence);
        let had_changes = !changes.is_empty();
        self.publish_held_report_ordered(store, changes, source, order, agent_served);
        if refreshed
            && !had_changes
            && let Some(person) = host
        {
            self.publish_open_items(store, &person);
        }
        Ok(())
    }

    pub(in crate::bridge::server) fn hold_snapshot_status(
        &self,
        agent: &str,
        person: &str,
    ) -> (
        enclos_protocol::feature_progress::Availability,
        Option<i64>,
        bool,
    ) {
        use enclos_protocol::feature_progress::Availability;
        match self
            .decision_projection
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .hold_observations
            .get(agent)
            .filter(|(owner, _)| owner == person)
            .map(|(_, observation)| *observation)
        {
            Some(observation) if observation.current() => (
                Availability::Current,
                Some(observation.observed_at),
                observation.truncated,
            ),
            Some(observation) => (
                Availability::Stale,
                Some(observation.observed_at),
                observation.truncated,
            ),
            None => (Availability::Unknown, None, false),
        }
    }

    pub(super) fn stale_hold_snapshot(&self, requests: &mut HeldTaskRequests, agent: &str) {
        requests.observations.remove(agent);
        requests.alert_observations.remove(agent);
        requests.reminder_candidates.remove(agent);
        if let Some((_, observation)) = self
            .decision_projection
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .hold_observations
            .get_mut(agent)
        {
            observation.invalidated = true;
        }
    }
}
