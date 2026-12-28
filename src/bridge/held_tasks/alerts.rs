use super::*;

impl Hub {
    /// Full fresh reports are the scheduler tick. A resumed connection must
    /// re-establish continuous observation before it can claim anything.
    pub(in crate::bridge::server) fn remind_held(
        self: &Arc<Self>,
        store: &Store,
        agent: &str,
    ) -> rusqlite::Result<()> {
        let Some((pusher, _)) = &self.push else {
            return Ok(());
        };
        let Some(person) = store.host_person()? else {
            return Ok(());
        };
        if self.person_connected(&person) || !self.serves(agent) {
            return Ok(());
        }
        let mut devices = Vec::new();
        for device in store.devices()? {
            if device.person == person
                && device.push_token.is_some()
                && store.quiet_decisions(&device.id)?
            {
                devices.push(device);
                if devices.len() == MAX_REMINDER_DEVICES {
                    break;
                }
            }
        }
        if devices.is_empty() {
            return Ok(());
        }
        let requests = self
            .held_tasks
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        let plugins = self.plugins.lock().unwrap_or_else(crate::bridge::poisoned);
        let agents = self.agents.read().unwrap_or_else(crate::bridge::poisoned);
        if !plugins
            .get(agent)
            .and_then(|plugin| plugin.endpoint.as_ref())
            .is_some_and(|endpoint| agents.contains(endpoint))
        {
            return Ok(());
        }
        let host_now = now();
        let Some(observation) = requests
            .observations
            .get(agent)
            .copied()
            .filter(|o| o.current_at(host_now))
        else {
            return Ok(());
        };
        let Some(candidates) = requests.reminder_candidates.get(agent) else {
            return Ok(());
        };
        for (task, candidate) in candidates {
            if !reminder_due(candidate, observation) {
                continue;
            }
            let Some(card) = store.held_task(agent, task)? else {
                continue;
            };
            if !reminder_matches(&card, &person, candidate) {
                continue;
            }
            let conversation = card.info.conversation.as_str();
            let Some(seq) = store.held_notice_seq(conversation, task)? else {
                continue;
            };
            if !store.claim_hold_reminder(
                &person,
                agent,
                task,
                &candidate.episode,
                card.info.revision,
                host_now,
            )? {
                continue;
            }
            self.held_told(store, &card, true);
            for device in &devices {
                let Some(token) = device.push_token.clone() else {
                    continue;
                };
                let hub = Arc::downgrade(self);
                let agent = agent.to_owned();
                let task = task.clone();
                let expected_device = device.clone();
                let candidate = candidate.clone();
                let revision = card.info.revision;
                let check = move || {
                    let Some(hub) = hub.upgrade() else {
                        return false;
                    };
                    hub.reminder_still_current(
                        &agent,
                        &task,
                        &expected_device,
                        revision,
                        &candidate,
                    )
                };
                pusher.push(crate::bridge::push::Job {
                    device: device.id.clone(),
                    person: device.person.clone(),
                    token,
                    push_key: device.push_key.clone(),
                    seq,
                    preview: decision_preview(&card.info),
                    decision_is_current: Some(Box::new(check)),
                });
            }
        }
        Ok(())
    }

    pub(super) fn push_held_fallback(
        &self,
        store: &Store,
        paired: &[Device],
        card: &StoredHeldTask,
        seq: i64,
        source: SnapshotReport<'_>,
        sending: Arc<needs_you::Sending>,
    ) {
        let Some((pusher, _)) = &self.push else {
            return;
        };
        if self.person_connected(&card.owner) {
            return;
        }
        for device in paired.iter().filter(|device| device.person == card.owner) {
            let Some(token) = device.push_token.clone() else {
                continue;
            };
            if !store.quiet_decisions(&device.id).is_ok_and(|quiet| quiet) {
                continue;
            }
            let preview = decision_preview(&card.info);
            let (hub, connection, card, expected_device) = (
                Arc::downgrade(source.hub),
                source.connection.to_owned(),
                card.clone(),
                device.clone(),
            );
            let generation = source.generation;
            let sending = Arc::clone(&sending);
            let check = move || {
                // Kept with the push, so the hold's ping settles with it.
                let _sending = &sending;
                hub.upgrade().is_some_and(|hub| {
                    hub.fallback_still_current(&card, &expected_device, &connection, generation)
                })
            };
            pusher.push(crate::bridge::push::Job {
                device: device.id.clone(),
                person: device.person.clone(),
                token,
                push_key: device.push_key.clone(),
                seq,
                preview,
                decision_is_current: Some(Box::new(check)),
            });
        }
    }

    fn fallback_still_current(
        &self,
        expected: &StoredHeldTask,
        device: &Device,
        connection: &str,
        generation: u64,
    ) -> bool {
        use enclos_protocol::held_task::DecisionOwner;
        let agent = &expected.info.agent;
        // Check presence before taking any other bridge guard, as reminders
        // do: presentation holds devices while it reads agents, so waiting
        // for devices under the guards below can deadlock behind a queued
        // agents writer. A phone can still connect after this check and
        // before transport, the same window reminders have.
        if self.person_connected(&device.person) {
            return false;
        }
        let Ok(store) = self.store() else {
            return false;
        };
        let current = {
            let requests = self
                .held_tasks
                .lock()
                .unwrap_or_else(crate::bridge::poisoned);
            let plugins = self.plugins.lock().unwrap_or_else(crate::bridge::poisoned);
            let agents = self.agents.read().unwrap_or_else(crate::bridge::poisoned);
            #[cfg(test)]
            if let Some(checkpoint) = &requests.holding_fallback_sources {
                checkpoint();
            }
            if !plugins.get(agent).is_some_and(|plugin| {
                plugin.generation == generation
                    && plugin
                        .endpoint
                        .as_ref()
                        .is_some_and(|endpoint| agents.contains(endpoint))
            }) || requests.connections.get(agent).map(String::as_str) != Some(connection)
                || !requests
                    .observations
                    .get(agent)
                    .is_some_and(|observation| observation.current())
            {
                return false;
            }
            let Ok(_read) = store.db.unchecked_transaction() else {
                return false;
            };
            Self::quiet_device_current(&store, device)
                && store
                    .home_of(agent)
                    .is_ok_and(|home| home.as_deref() == Some(expected.info.conversation.as_str()))
                && store
                    .held_task(agent, expected.info.task.as_str())
                    .is_ok_and(|card| {
                        card.is_some_and(|card| {
                            card.info.conversation == expected.info.conversation
                                && card.same_alert_fence(expected)
                                && card.info.revision == expected.info.revision
                                && card.info.state == HeldTaskState::Held
                                && card.decision_owner == Some(DecisionOwner::Person)
                                && !card.prior_answer_unresolved
                                && card.visible_to(&device.person)
                        })
                    })
        };
        // The person may have connected while the guards above waited. With
        // every guard and the read released, look again without waiting: a
        // busy device guard (an ordinary broadcast) proves nothing, so the
        // early check stands rather than drop the alert.
        current
            && match self.devices.try_lock() {
                Ok(devices) => !devices
                    .values()
                    .any(|(owner, _, _)| *owner == device.person),
                Err(std::sync::TryLockError::WouldBlock) => true,
                Err(std::sync::TryLockError::Poisoned(_)) => crate::bridge::stop_on_poison(),
            }
    }

    fn quiet_device_current(store: &Store, device: &Device) -> bool {
        store
            .host_person()
            .is_ok_and(|owner| owner.as_deref() == Some(&device.person))
            && store.quiet_decisions(&device.id).is_ok_and(|quiet| quiet)
            && store.device(&device.id).is_ok_and(|current| {
                current.is_some_and(|current| {
                    current.person == device.person
                        && current.noise_key == device.noise_key
                        && current.device_key == device.device_key
                        && current.push_key == device.push_key
                        && current.push_token == device.push_token
                })
            })
    }

    fn person_connected(&self, person: &str) -> bool {
        self.devices
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .values()
            .any(|(owner, _, _)| owner == person)
    }

    fn reminder_still_current(
        &self,
        agent: &str,
        task: &str,
        device: &Device,
        revision: u64,
        candidate: &ReminderCandidate,
    ) -> bool {
        let person = device.person.as_str();
        if self.person_connected(person) || !self.serves(agent) {
            return false;
        }
        let Ok(store) = self.store() else {
            return false;
        };
        let requests = self
            .held_tasks
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        let plugins = self.plugins.lock().unwrap_or_else(crate::bridge::poisoned);
        let agents = self.agents.read().unwrap_or_else(crate::bridge::poisoned);
        if !plugins
            .get(agent)
            .and_then(|plugin| plugin.endpoint.as_ref())
            .is_some_and(|endpoint| agents.contains(endpoint))
        {
            return false;
        }
        let Ok(_read) = store.db.unchecked_transaction() else {
            return false;
        };
        let Some(observation) = requests
            .observations
            .get(agent)
            .copied()
            .filter(|o| o.current())
        else {
            return false;
        };
        requests
            .reminder_candidates
            .get(agent)
            .and_then(|tasks| tasks.get(task))
            .is_some_and(|now| {
                now.episode == candidate.episode
                    && now.first_seen == candidate.first_seen
                    && reminder_due(now, observation)
            })
            && Self::quiet_device_current(&store, device)
            && store.held_task(agent, task).is_ok_and(|card| {
                card.is_some_and(|card| {
                    card.info.revision == revision
                        && reminder_matches(&card, person, candidate)
                        && store.home_of(agent).is_ok_and(|home| {
                            home.as_deref() == Some(card.info.conversation.as_str())
                        })
                        && card.matches_alert_episode(person, &candidate.episode)
                })
            })
    }
}
