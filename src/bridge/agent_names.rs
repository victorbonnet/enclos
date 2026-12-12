//! Shared agent display names live with the bridge, independent of runtime identifiers.
use super::*;
use enclos_protocol::agent_name::{AgentName, NameMetadata, NameSet};
use enclos_protocol::plugin::{ErrorBody, ErrorCode};

/// Leave room in one Noise frame even for the longest legal envelope id.
pub(super) const AGENT_MESSAGE_BUDGET: usize = 60 * 1024;

/// Whether `message` fits one device-leg message, whatever its id.
pub(super) fn agent_message_fits(message: &ToDevice) -> Result<bool, String> {
    let envelope = enclos_protocol::Envelope::new(
        MessageId::new("m".repeat(128)).expect("a bounded message id"),
        message,
    );
    serde_json::to_vec(&envelope)
        .map(|bytes| bytes.len() <= AGENT_MESSAGE_BUDGET)
        .map_err(|error| error.to_string())
}

/// Keep ordinary names inline; a large inventory receives its names in bounded follow-up frames.
pub(super) fn agent_inventory_messages(agents: Vec<AgentInfo>) -> Result<Vec<ToDevice>, String> {
    let mut inventory = ToDevice::AgentsList { agents };
    if agent_message_fits(&inventory)? {
        return Ok(vec![inventory]);
    }
    let ToDevice::AgentsList { agents } = &mut inventory else {
        unreachable!("constructed an agent inventory");
    };
    let names: Vec<_> = agents
        .iter_mut()
        .filter_map(|agent| {
            let name = (agent.name_revision != 0 || agent.display_name.is_some()).then(|| {
                ToDevice::AgentName(AgentName {
                    agent: agent.agent.clone(),
                    revision: agent.name_revision,
                    display_name: agent.display_name.take(),
                    of: String::new(),
                })
            });
            agent.name_revision = 0;
            name
        })
        .collect();
    if !agent_message_fits(&inventory)? {
        return Err("The host has too many agents to fit its inventory in one app message.".into());
    }
    let mut messages = Vec::with_capacity(names.len() + 1);
    messages.push(inventory);
    for name in names {
        if !agent_message_fits(&name)? {
            return Err("An agent name is too large to send to the app.".into());
        }
        messages.push(name);
    }
    Ok(messages)
}

fn name_error(of: &str, code: ErrorCode, message: impl Into<String>) -> ErrorBody {
    ErrorBody {
        // `of` is the id of a request the bridge decoded, so always valid.
        of: MessageId::new(of).ok(),
        code,
        message: message.into(),
    }
}

/// A database failure: the device is told it failed, the host's log why.
fn storage_error(of: &str, e: rusqlite::Error) -> ErrorBody {
    eprintln!("enclos app: an agent name could not be read or saved: {e}");
    name_error(
        of,
        ErrorCode::Internal,
        "The agent name could not be read or saved. Try again later.",
    )
}

fn name_message(agent: &str, metadata: NameMetadata, of: String) -> ToDevice {
    ToDevice::AgentName(AgentName {
        agent: agent.into(),
        revision: metadata.revision,
        display_name: metadata.display_name,
        of,
    })
}

impl Hub {
    /// Another listed agent whose handle or address `name` reads as: a
    /// display name must not pass one agent off as another. Compared
    /// ignoring case, joiners ([`enclos_protocol::visible::bare`]: "main"
    /// with an emoji selector is "main"), a leading `@`, and whatever comes
    /// before a last `/`, so neither "lab/main" nor "prod/main" may name
    /// another agent than `main`.
    pub(super) fn handle_taken(&self, agent: &str, name: &str) -> Option<String> {
        let bare = enclos_protocol::visible::bare(name);
        let read = bare
            .rsplit('/')
            .next()
            .unwrap_or(&bare)
            .trim()
            .trim_start_matches('@');
        self.agents()
            .iter()
            .filter(|a| a.name != agent)
            .map(|a| a.name.rsplit('/').next().unwrap_or(&a.name))
            .find(|handle| handle.eq_ignore_ascii_case(read))
            .map(str::to_owned)
    }

    /// `metadata` as `person` is shown it: a saved name that reads as an
    /// agent listed since it was set is left out, so the agent shows as its
    /// stable address until its name is changed.
    pub(super) fn shown_name(&self, agent: &str, mut metadata: NameMetadata) -> NameMetadata {
        if metadata
            .display_name
            .as_deref()
            .is_some_and(|name| self.handle_taken(agent, name).is_some())
        {
            metadata.display_name = None;
        }
        metadata
    }

    fn name_authority(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        agent: &str,
        write: bool,
    ) -> Result<(), (ErrorCode, String)> {
        // A database the bridge cannot read is its fault, not a refusal
        self.avatar_authority(store, device, person, agent, false)
            .map_err(|e| match e {
                super::avatars::PhotoError::Internal(_) => (
                    ErrorCode::Internal,
                    "The agent name could not be read or saved. Try again later.".to_owned(),
                ),
                e => (ErrorCode::NotAllowed, e.message().to_owned()),
            })?;
        if !self.sees_agent_in(store, person, agent).map_err(|e| {
            eprintln!("enclos app: an agent name request failed: {e}");
            (
                ErrorCode::Internal,
                "The agent name could not be read or saved. Try again later.".to_owned(),
            )
        })? {
            return Err((
                ErrorCode::NotAllowed,
                "This agent is not shared with you.".into(),
            ));
        }
        if write {
            self.host_authority(store, device, person)?;
        }
        Ok(())
    }

    pub(super) fn get_agent_name(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        agent: &str,
        of: String,
    ) -> Result<ToDevice, ErrorBody> {
        self.name_authority(store, device, person, agent, false)
            .map_err(|(code, why)| name_error(&of, code, why))?;
        let metadata = store.agent_name(agent).map_err(|e| storage_error(&of, e))?;
        Ok(name_message(agent, self.shown_name(agent, metadata), of))
    }

    pub(super) fn set_agent_name(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        edit: &NameSet,
        of: String,
    ) -> Result<ToDevice, ErrorBody> {
        self.name_authority(store, device, person, &edit.agent, true)
            .map_err(|(code, why)| name_error(&of, code, why))?;
        let normalized = enclos_protocol::agent_name::normalize(edit.display_name.as_deref())
            .map_err(|e| name_error(&of, ErrorCode::BadMessage, e))?;
        if let Some(handle) = normalized
            .as_deref()
            .and_then(|name| self.handle_taken(&edit.agent, name))
        {
            return Err(name_error(
                &of,
                ErrorCode::BadMessage,
                format!(
                    "{handle} is another agent's handle: choose a name that does not read as it."
                ),
            ));
        }
        let Some(saved) = store
            .set_agent_name(
                &edit.agent,
                edit.revision,
                normalized.as_deref(),
                (&device.id, person),
            )
            .map_err(|e| storage_error(&of, e))?
        else {
            return Err(name_error(
                &of,
                ErrorCode::Conflict,
                "The agent name changed on another device. Refresh and try again.",
            ));
        };
        if saved.revision != edit.revision {
            // Never send shared metadata to a device that was unpaired while connected.
            let paired = store.devices().map_err(|e| storage_error(&of, e))?;
            let host = store.host_person().map_err(|e| storage_error(&of, e))?;
            let broadcast = name_message(&edit.agent, saved.clone(), String::new());
            for (id, (person, sender, _)) in self
                .devices
                .lock()
                .unwrap_or_else(crate::bridge::poisoned)
                .iter()
            {
                if self.sees_agent_with_host(host.as_deref(), person, &edit.agent)
                    && paired
                        .iter()
                        .any(|device| &device.id == id && &device.person == person)
                {
                    let _ = sender.send(broadcast.clone());
                }
            }
        }
        Ok(name_message(&edit.agent, saved, of))
    }
}

impl Hub {
    /// CLI imports commit to the same store in another process. Deliver their
    /// revisions without a device reconnect or an explicit agents.list request.
    pub(super) fn broadcast_presentation_changes(&self, store: &Store) -> Result<(), String> {
        let names = store.agent_name_metadata().map_err(|e| e.to_string())?;
        let photos = store.avatar_metadata().map_err(|e| e.to_string())?;
        let paired = store.devices().map_err(|e| e.to_string())?;
        let mut known = self
            .presentation_revisions
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        for agent in self.agents().iter() {
            let name = names.get(&agent.name).cloned().unwrap_or_default();
            let photo = photos.get(&agent.name).cloned().unwrap_or_default();
            let previous = known.get(&agent.name).copied().unwrap_or_default();
            let mut updates = Vec::new();
            if name.revision != previous.0 {
                updates.push(name_message(
                    &agent.name,
                    self.shown_name(&agent.name, name.clone()),
                    String::new(),
                ));
            }
            if photo.revision != previous.1 {
                updates.push(super::avatars::photo_message(
                    &agent.name,
                    store.avatar(&agent.name).map_err(|e| e.to_string())?,
                    String::new(),
                ));
            }
            let host = store.host_person().map_err(|e| e.to_string())?;
            for (id, (person, sender, _)) in self
                .devices
                .lock()
                .unwrap_or_else(crate::bridge::poisoned)
                .iter()
            {
                if self.sees_agent_with_host(host.as_deref(), person, &agent.name)
                    && paired.iter().any(|d| &d.id == id && &d.person == person)
                {
                    for update in &updates {
                        let _ = sender.send(update.clone());
                    }
                }
            }
            known.insert(agent.name.clone(), (name.revision, photo.revision));
        }
        Ok(())
    }
}
