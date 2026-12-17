//! Authority shared by operations reserved for the host's person.
use super::{Device, Hub, Store};
use crate::model::audit::Actor;
use enclos_protocol::plugin::ErrorCode;

/// Who a paired device's request is in the engine's audit log, the same on
/// every bridge path: its person and device, and the request when the entry
/// answers one, on this host.
pub(super) fn device_actor(person: &str, device: &str, request: Option<&str>) -> Actor {
    let user = match request {
        Some(request) => format!("{person} (device {device}, request {request})"),
        None => format!("{person} (device {device})"),
    };
    Actor::on_this_host(user)
}

impl Hub {
    /// Append each supported feature here so authentication has one capability list.
    pub(super) fn capabilities_in(
        &self,
        store: &Store,
        person: &str,
    ) -> rusqlite::Result<Vec<String>> {
        let host = store.host_person()?;
        Ok(self.capabilities_for_host(host.as_deref(), person))
    }

    #[cfg(test)]
    pub(super) fn capabilities(&self, person: &str) -> Vec<String> {
        let host = self.known_host().ok().flatten();
        self.capabilities_for_host(host.as_deref(), person)
    }

    fn capabilities_for_host(&self, host: Option<&str>, person: &str) -> Vec<String> {
        let mut capabilities = vec![
            enclos_protocol::device::OPEN_ITEMS.to_owned(),
            enclos_protocol::device::HELD_TASK_GET.to_owned(),
            enclos_protocol::device::OPEN_ITEM_DISMISS.to_owned(),
            enclos_protocol::device::QUESTION_CLOSE.to_owned(),
            enclos_protocol::device::SUGGESTED_REPLIES.to_owned(),
            enclos_protocol::device::USAGE.to_owned(),
            enclos_protocol::device::USAGE_SERIES.to_owned(),
            enclos_protocol::device::USAGE_COST.to_owned(),
            enclos_protocol::device::MESSAGE_BEGIN.to_owned(),
            enclos_protocol::device::VOICE_CONVERSATIONS.to_owned(),
            enclos_protocol::device::ARTEFACTS.to_owned(),
        ];
        if host == Some(person) {
            capabilities.push(enclos_protocol::device::AUDIT.to_owned());
            capabilities.push(enclos_protocol::device::HELD_TASK_DECISIONS.to_owned());
            capabilities.push(enclos_protocol::device::FEATURE_PROGRESS_GET.to_owned());
            capabilities.push(enclos_protocol::device::HELD_TASK_BOARD.to_owned());
            capabilities.push(enclos_protocol::device::HELD_TASK_ANSWER.to_owned());
            capabilities.push(enclos_protocol::device::APPROVAL_CLOSE.to_owned());
            capabilities.push(enclos_protocol::device::AGENT_FORGET.to_owned());
            if self.provisioning.is_some() {
                capabilities.push(enclos_protocol::device::SANDBOXES.to_owned());
                capabilities.push(enclos_protocol::device::RUNTIME_UPDATE.to_owned());
            }
            if self.pausing.is_some() {
                capabilities.push(enclos_protocol::device::PAUSE.to_owned());
                capabilities.push(enclos_protocol::device::PAUSE_SUBSET.to_owned());
            }
        }
        capabilities
    }

    /// Recheck the host's current person and both keys of this paired device
    /// from one coherent SQLite snapshot.
    ///
    /// An early host-person mismatch check rejects before reading `devices`,
    /// preserving `NotAllowed` when the host identity already mismatches even
    /// if `devices` is unavailable. Only a mismatch rejects early; when it
    /// matches, the single SQLite statement in [`Store::host_device_authority`]
    /// remains the sole grant decision and linearization point, so host or
    /// device changes across the two reads can never authorize incorrectly.
    ///
    /// Database details stay on the host, including before authority is established.
    pub(super) fn host_authority(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
    ) -> Result<(), (ErrorCode, String)> {
        let internal = |e: rusqlite::Error| {
            eprintln!("enclos app: host authority could not be read: {e}");
            (
                ErrorCode::Internal,
                "The host's device access could not be checked. Try again later.".to_owned(),
            )
        };
        let host_mismatch = || {
            (
                ErrorCode::NotAllowed,
                "Only the host's person can use this operation. The host's identity must be known."
                    .to_owned(),
            )
        };
        if store.host_person().map_err(internal)?.as_deref() != Some(person) {
            return Err(host_mismatch());
        }
        let (host_person, paired) = store.host_device_authority(&device.id).map_err(internal)?;
        if host_person.as_deref() != Some(person) {
            return Err(host_mismatch());
        }
        if paired.is_none_or(|d| {
            d.person != person
                || d.noise_key != device.noise_key
                || d.device_key != device.device_key
        }) {
            return Err((
                ErrorCode::NotAllowed,
                "This device is no longer paired with these keys.".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_is_audited_as_its_person_and_device_on_this_host() {
        let here = Actor::on_this_host(String::new()).host;
        assert_eq!(
            device_actor("alice@example.com", "d-1", None),
            Actor {
                user: "alice@example.com (device d-1)".into(),
                host: here.clone(),
            }
        );
        assert_eq!(
            device_actor("alice@example.com", "d-1", Some("r-1")).user,
            "alice@example.com (device d-1, request r-1)"
        );
    }

    #[test]
    fn host_authority_rejects_host_mismatch_even_when_devices_table_is_unavailable() {
        use crate::bridge::server::{Hub, SILENCE};
        use crate::bridge::transport::Transport;
        use crate::layout::Layout;

        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::new(
            Transport::Tailscale,
            std::sync::Arc::new(|_| Err("unused".into())),
            dir.path().join("bridge.db"),
            Layout::at(dir.path().join("enclos")),
            vec![7; 32],
            vec![],
            Some("alice".into()),
            SILENCE,
        );
        let store = hub.store().unwrap();
        let device = Device {
            id: "phone".into(),
            name: "Phone".into(),
            person: "alice".into(),
            noise_key: vec![1; 32],
            device_key: vec![2; 32],
            push_key: vec![],
            push_token: None,
            paired: 0,
            seen: None,
            node: None,
        };
        store.add_device(&device).unwrap();
        assert!(hub.host_authority(&store, &device, "alice").is_ok());

        let db = rusqlite::Connection::open(&hub.store_path).unwrap();
        db.execute("DROP TABLE devices", []).unwrap();

        let (code, message) = hub.host_authority(&store, &device, "guest").unwrap_err();
        assert_eq!(code, ErrorCode::NotAllowed);
        assert!(!message.contains("devices"));

        let (code, message) = hub.host_authority(&store, &device, "alice").unwrap_err();
        assert_eq!(code, ErrorCode::Internal);
        assert!(!message.contains("devices"));

        db.execute("DELETE FROM settings WHERE name = 'host_person'", [])
            .unwrap();
        let (code, message) = hub.host_authority(&store, &device, "alice").unwrap_err();
        assert_eq!(code, ErrorCode::NotAllowed);
        assert!(!message.contains("devices"));

        db.execute("DROP TABLE settings", []).unwrap();
        let (code, message) = hub.host_authority(&store, &device, "guest").unwrap_err();
        assert_eq!(code, ErrorCode::Internal);
        assert!(!message.contains("settings"));
    }
}
