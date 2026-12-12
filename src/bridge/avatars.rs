//! Host-owned agent photos: decode a bounded raster, normalize it, then publish a versioned asset.
use super::super::store::StoredAvatar;
use super::*;
use enclos_protocol::avatar::{AgentAvatar, AvatarSet, MAX_AVATAR_BYTES};
use enclos_protocol::plugin::{ErrorBody, ErrorCode};

pub(crate) fn normalize(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.is_empty() || bytes.len() > MAX_AVATAR_BYTES {
        return Err("Choose a smaller image.".into());
    }
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| e.to_string())?;
    if !matches!(
        reader.format(),
        Some(image::ImageFormat::Jpeg | image::ImageFormat::Png)
    ) {
        return Err("Choose a JPEG or PNG image.".into());
    }
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(512);
    limits.max_image_height = Some(512);
    limits.max_alloc = Some(8 * 1024 * 1024);
    reader.limits(limits);
    let unreadable = |e: image::ImageError| match e {
        image::ImageError::Limits(_) => "This image is too large.".to_owned(),
        _ => "This image cannot be read.".to_owned(),
    };
    let mut decoder = reader.into_decoder().map_err(unreadable)?;
    // Applied before the metadata is dropped: a phone's portrait photo is
    // stored as it is taken, sideways, with an orientation tag
    let orientation = image::ImageDecoder::orientation(&mut decoder)
        .unwrap_or(image::metadata::Orientation::NoTransforms);
    let mut photo = image::DynamicImage::from_decoder(decoder).map_err(unreadable)?;
    photo.apply_orientation(orientation);
    let photo = photo
        .resize_to_fill(256, 256, image::imageops::FilterType::Triangle)
        .to_rgb8();
    for quality in [85, 75, 60, 40] {
        let mut out = Vec::new();
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality)
            .encode_image(&photo)
            .map_err(|e| e.to_string())?;
        if out.len() <= MAX_AVATAR_BYTES {
            return Ok(out);
        }
    }
    Err("Choose a less detailed photo.".into())
}

/// Why a photo request failed, with the error code the device gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PhotoError {
    /// Not the host's person, or a device no longer paired.
    NotAllowed(String),
    /// No such agent for this person.
    UnknownAgent(String),
    /// The upload is not an image the host takes.
    Invalid(String),
    /// Another device changed the photo since the revision the edit names.
    Conflict(String),
    /// The bridge's database failed.
    Internal(String),
}

impl PhotoError {
    pub(super) fn code(&self) -> ErrorCode {
        match self {
            PhotoError::NotAllowed(_) => ErrorCode::NotAllowed,
            PhotoError::UnknownAgent(_) => ErrorCode::UnknownAgent,
            PhotoError::Invalid(_) => ErrorCode::BadMessage,
            PhotoError::Conflict(_) => ErrorCode::Conflict,
            PhotoError::Internal(_) => ErrorCode::Internal,
        }
    }
    pub(super) fn message(&self) -> &str {
        match self {
            PhotoError::NotAllowed(m)
            | PhotoError::UnknownAgent(m)
            | PhotoError::Invalid(m)
            | PhotoError::Conflict(m)
            | PhotoError::Internal(m) => m,
        }
    }
    fn into_error(self, of: MessageId) -> ToDevice {
        ToDevice::Error(ErrorBody {
            of: Some(of),
            code: self.code(),
            message: self.message().to_owned(),
        })
    }
}

/// A storage failure: the database's own words go to the host's log, and
/// the device, another person's included, gets a fixed message.
fn internal(e: impl std::fmt::Display) -> PhotoError {
    eprintln!("enclos app: an agent photo request failed: {e}");
    PhotoError::Internal("The agent photo could not be read or saved. Try again later.".into())
}

pub(super) fn photo_message(agent: &str, photo: StoredAvatar, of: String) -> ToDevice {
    ToDevice::AgentAvatar(AgentAvatar {
        agent: agent.into(),
        revision: photo.revision,
        version: photo.version,
        image: photo.image.map(|b| encode(&b)),
        of,
    })
}

impl Hub {
    /// Whether `person` is shown `agent` given the persisted `host` identity:
    /// the one rule `agents.list`, a photo's or a name's reading, their
    /// broadcasts, and opening or using a conversation share. Only the host's
    /// person is shown the served agents: a device paired for another login is
    /// shown none until sharing (ADR 0043, proposed) says which. A test may set
    /// what one person is shown through the test-only `audience` stand-in,
    /// which changes nothing in a run.
    pub(super) fn sees_agent_with_host(
        &self,
        host: Option<&str>,
        person: &str,
        agent: &str,
    ) -> bool {
        match self.audience_of(person) {
            Some(shown) => shown.contains(agent),
            None => self.serves(agent) && host == Some(person),
        }
    }

    /// Whether `person` may talk to `agent` given the persisted `host` identity.
    pub(super) fn may_talk_to_with_host(
        &self,
        host: Option<&str>,
        person: &str,
        agent: &str,
    ) -> bool {
        match self.audience_of(person) {
            Some(shown) => shown.contains(agent),
            None => host == Some(person),
        }
    }

    /// Whether `person` is shown `agent`, using an already-open `Store`.
    pub(super) fn sees_agent_in(
        &self,
        store: &Store,
        person: &str,
        agent: &str,
    ) -> rusqlite::Result<bool> {
        if let Some(shown) = self.audience_of(person) {
            return Ok(shown.contains(agent));
        }
        if !self.serves(agent) {
            return Ok(false);
        }
        Ok(store.host_person()?.as_deref() == Some(person))
    }

    /// Whether `person` may talk to `agent`, using an already-open `Store`.
    pub(super) fn may_talk_to_in(
        &self,
        store: &Store,
        person: &str,
        agent: &str,
    ) -> rusqlite::Result<bool> {
        if let Some(shown) = self.audience_of(person) {
            return Ok(shown.contains(agent));
        }
        Ok(store.host_person()?.as_deref() == Some(person))
    }

    /// Whether `person` is shown `agent`: the one rule `agents.list`, a
    /// photo's or a name's reading, their broadcasts, and opening or using a
    /// conversation share. Only the host's person sees served agents until
    /// sharing names who else does; a database error is returned rather than
    /// treated as absence.
    #[cfg(test)]
    pub(super) fn sees_agent(&self, person: &str, agent: &str) -> rusqlite::Result<bool> {
        if let Some(shown) = self.audience_of(person) {
            return Ok(shown.contains(agent));
        }
        if !self.serves(agent) {
            return Ok(false);
        }
        Ok(self.known_host()?.as_deref() == Some(person))
    }

    /// Whether `person` may talk to `agent`, served now or not: the rule of
    /// [`Hub::sees_agent`] for a conversation that exists already, whose
    /// agent may be away (its message is kept, and answered as such).
    #[cfg(test)]
    pub(super) fn may_talk_to(&self, person: &str, agent: &str) -> rusqlite::Result<bool> {
        if let Some(shown) = self.audience_of(person) {
            return Ok(shown.contains(agent));
        }
        Ok(self.known_host()?.as_deref() == Some(person))
    }

    /// Whether a test-configured audience override allows `person` to access
    /// `agent` (`false` in production).
    pub(super) fn audience_allows(&self, person: &str, agent: &str) -> bool {
        self.audience_of(person)
            .is_some_and(|shown| shown.contains(agent))
    }

    /// What a test showed `person` (`Hub::show_to`); `None` in a run.
    fn audience_of(&self, _person: &str) -> Option<std::collections::HashSet<String>> {
        #[cfg(test)]
        {
            return self
                .audience
                .lock()
                .unwrap_or_else(crate::bridge::poisoned)
                .as_ref()
                .and_then(|by_person| by_person.get(_person))
                .cloned();
        }
        #[cfg(not(test))]
        None
    }

    /// The agents `person` is shown, as `agents.list` sends them.
    pub(super) fn agent_infos(
        &self,
        store: &Store,
        person: &str,
    ) -> Result<Vec<AgentInfo>, String> {
        // A photo or name that cannot be read is shown as none, not as a
        // refusal that ends the device's session
        let photos = store.avatar_metadata().unwrap_or_default();
        let names = store.agent_name_metadata().unwrap_or_default();
        let host = store.host_person().map_err(|e| e.to_string())?;
        let plugins = self.plugins.lock().unwrap_or_else(crate::bridge::poisoned);
        Ok(self
            .agents()
            .iter()
            .filter(|a| self.sees_agent_with_host(host.as_deref(), person, &a.name))
            .map(|a| {
                let name =
                    self.shown_name(&a.name, names.get(&a.name).cloned().unwrap_or_default());
                (a, name)
            })
            .map(|(a, name)| AgentInfo {
                display_name: name.display_name,
                name_revision: name.revision,
                can_edit_name: host.as_deref() == Some(person),
                avatar: photos.get(&a.name).cloned().unwrap_or_default(),
                can_edit_avatar: host.as_deref() == Some(person),
                can_manage_routines: host.as_deref() == Some(person),
                can_manage_model: host.as_deref() == Some(person),
                agent: a.name.clone(),
                runtime: a.runtime.clone(),
                capabilities: plugins
                    .get(&a.name)
                    .map(|p| p.capabilities.clone())
                    .unwrap_or_default(),
                abilities: vec!["read".to_owned(), "chat".to_owned()],
            })
            .collect())
    }

    pub(super) fn avatar_authority(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        agent: &str,
        write: bool,
    ) -> Result<(), PhotoError> {
        if !store
            .devices()
            .map_err(internal)?
            .iter()
            .any(|d| d.id == device.id && d.person == person)
        {
            return Err(PhotoError::NotAllowed(
                "This device is no longer paired.".into(),
            ));
        }
        if !self.sees_agent_in(store, person, agent).map_err(internal)? {
            return Err(PhotoError::UnknownAgent(
                "This agent is no longer listed by its host.".into(),
            ));
        }
        if write {
            self.host_authority(store, device, person)
                .map_err(|(code, message)| {
                    if code == ErrorCode::Internal {
                        PhotoError::Internal(message)
                    } else {
                        PhotoError::NotAllowed(message)
                    }
                })?;
        }
        Ok(())
    }

    pub(super) fn get_avatar(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        agent: &str,
        of: String,
    ) -> Result<ToDevice, PhotoError> {
        self.avatar_authority(store, device, person, agent, false)?;
        Ok(photo_message(
            agent,
            store.avatar(agent).map_err(internal)?,
            of,
        ))
    }

    pub(super) fn set_agent_avatar(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        edit: &AvatarSet,
        of: String,
    ) -> Result<ToDevice, PhotoError> {
        let agent = edit.agent.as_str();
        self.avatar_authority(store, device, person, agent, true)?;
        let normalized = if let Some(data) = edit.image.as_deref() {
            if data.len() > MAX_AVATAR_BYTES.div_ceil(3) * 4 {
                return Err(PhotoError::Invalid("Choose a smaller image.".into()));
            }
            let raw = decode("image", data)
                .map_err(|_| PhotoError::Invalid("The image data is not valid.".into()))?;
            Some(normalize(&raw).map_err(PhotoError::Invalid)?)
        } else {
            None
        };
        let Some(saved) = store
            .set_avatar(
                agent,
                edit.revision,
                normalized.as_deref(),
                (&device.id, person),
            )
            .map_err(internal)?
        else {
            return Err(PhotoError::Conflict(
                "The photo changed on another device. Refresh the agent page and try again.".into(),
            ));
        };
        // Every other paired device shown the agent; the device that asked
        // gets the reply instead. Per-agent revisions let devices ignore a
        // delayed broadcast from a concurrent update.
        // Saved already: a failure to read the devices only skips the
        // broadcast, and the device that asked still hears it was saved
        let paired = store.devices().unwrap_or_default();
        let host = store.host_person();
        let message = photo_message(agent, saved.clone(), String::new());
        match host {
            Ok(host) => {
                let devices = self.devices.lock().unwrap_or_else(crate::bridge::poisoned);
                for (id, (person, sender, _)) in devices.iter() {
                    if id != &device.id
                        && self.sees_agent_with_host(host.as_deref(), person, agent)
                        && paired.iter().any(|d| &d.id == id && &d.person == person)
                    {
                        let _ = sender.send(message.clone());
                    }
                }
            }
            Err(e) => {
                eprintln!("enclos app: avatar broadcast skipped: cannot read host person: {e}");
            }
        }
        Ok(photo_message(agent, saved, of))
    }

    /// What answers `agent.avatar.set`, in order: the saved photo; or, when
    /// it failed and the person may still read it, the current photo then
    /// the error, so the device redraws what the host has.
    pub(super) fn avatar_set_replies(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        edit: &AvatarSet,
        id: MessageId,
    ) -> Vec<ToDevice> {
        match self.set_agent_avatar(store, device, person, edit, id.to_string()) {
            Ok(photo) => vec![photo],
            Err(e) => {
                let mut replies = Vec::new();
                if let Ok(current) =
                    self.get_avatar(store, device, person, &edit.agent, String::new())
                {
                    replies.push(current);
                }
                replies.push(e.into_error(id));
                replies
            }
        }
    }

    /// What answers `agent.avatar.get`: the photo, or the error.
    pub(super) fn avatar_get_reply(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        agent: &str,
        id: MessageId,
    ) -> ToDevice {
        self.get_avatar(store, device, person, agent, id.to_string())
            .unwrap_or_else(|e| e.into_error(id))
    }
}
