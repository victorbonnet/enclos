//! A voice conversation: the spoken turns a person has with an agent
//! between opening the app's voice mode and ending it, with the agent's
//! answers (ADR 0085, proposed). It is part of its conversation, whose
//! runtime keeps one exchange; a device shows it apart.

use serde::{Deserialize, Serialize};

use crate::VoiceId;

/// What a message names its voice conversation with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceConversation {
    /// Made by the device as voice mode opens.
    pub id: VoiceId,
    /// The device's request for a summary once the voice conversation
    /// ended, and the agent's reply to it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub summary: bool,
}

impl VoiceConversation {
    /// Whether a message of a device may name it: a spoken turn's is not a
    /// summary, and only a summary is asked for in a message that is not
    /// spoken.
    pub fn fits(voice: Option<&Self>, spoken: bool) -> bool {
        voice.is_none_or(|voice| voice.summary != spoken)
    }

    /// What the agent's message of `kind` that answers a message of this
    /// voice conversation names: the summary is the reply alone, not a
    /// runtime's notice on the way to it.
    pub fn answered(self, kind: &str) -> Self {
        Self {
            summary: self.summary && kind == "reply",
            ..self
        }
    }
}
