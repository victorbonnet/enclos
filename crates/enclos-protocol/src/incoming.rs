//! Files a person sends an agent with a message (#298, ADR 0076, proposed):
//! what `message.begin` declares and what `message.part` carries, on the
//! device leg and again on the plugin leg (`docs/protocol.md`, Sending
//! files). Each message is checked here on its own; whether a part is the
//! next one of the message being sent is the receiver's check.

use serde::{Deserialize, Serialize};

use crate::ids::MessageId;

/// The most files of one message.
pub const MAX_FILES: usize = 4;
/// The largest file, in bytes.
pub const MAX_FILE_BYTES: u64 = 10_000_000;
/// The most bytes one part carries: as `attachment.data`, its base64 fits a
/// Noise message.
pub const MAX_PART_BYTES: usize = crate::device::ATTACHMENT_CHUNK;
/// The most characters of a file's name, as an agent's files' rule.
pub const MAX_NAME_CHARS: usize = 120;
/// The most bytes of a file's name.
pub const MAX_NAME_BYTES: usize = 255;

/// Every file an agent takes: extension (any case), the one media type it
/// is sent as, and whether it is a photo. Documents are those Hermes takes
/// (`SUPPORTED_DOCUMENT_TYPES`); `.py` and `.sh` are text, never run.
/// Photos are JPEG, PNG, WebP and GIF (a phone converts HEIC to JPEG). No
/// HTML, SVG, audio, video or executable.
pub const FILE_TYPES: &[(&str, &str, bool)] = &[
    (".jpg", "image/jpeg", true),
    (".jpeg", "image/jpeg", true),
    (".png", "image/png", true),
    (".webp", "image/webp", true),
    (".gif", "image/gif", true),
    (".pdf", "application/pdf", false),
    (".md", "text/markdown", false),
    (".txt", "text/plain", false),
    (".csv", "text/csv", false),
    (".log", "text/plain", false),
    (".json", "application/json", false),
    (".xml", "application/xml", false),
    (".yaml", "application/yaml", false),
    (".yml", "application/yaml", false),
    (".toml", "application/toml", false),
    (".py", "text/plain", false),
    (".sh", "text/plain", false),
    (".zip", "application/zip", false),
    (".doc", "application/msword", false),
    (".xls", "application/vnd.ms-excel", false),
    (".ppt", "application/vnd.ms-powerpoint", false),
    (
        ".docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        false,
    ),
    (
        ".xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        false,
    ),
    (
        ".pptx",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        false,
    ),
];

/// The one type of a voice clip, the file of a spoken turn (ADR 0085,
/// proposed): extension and media type. Taken only in a message marked
/// `spoken`, which carries nothing else.
pub const VOICE_TYPES: &[(&str, &str)] = &[(".wav", "audio/wav")];

/// Whether a file of type `mime` named `name` is a voice clip
/// ([`VOICE_TYPES`]). Declared, not proven.
pub fn is_voice_clip(mime: &str, name: &str) -> bool {
    name.rfind('.').filter(|&at| at > 0).is_some_and(|dot| {
        VOICE_TYPES
            .iter()
            .any(|(ext, typed)| ext.eq_ignore_ascii_case(&name[dot..]) && *typed == mime)
    })
}

/// Why a file or a part was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IncomingError {
    #[error("a file holds 1 to 10,000,000 bytes")]
    Size,
    #[error("a file's type is not one an agent takes, or its name's extension is not its type's")]
    Type,
    #[error("a file's name is one visible component of at most 120 characters, not `.` or `..`")]
    Name,
    #[error("a message carries 1 to 4 files")]
    Count,
    #[error("a part holds 1 to 45,000 bytes, as unpadded base64url")]
    Part,
    #[error(
        "a spoken message carries one voice clip and no text, or text and no file; a voice clip comes only in a spoken message"
    )]
    Spoken,
    #[error("only a spoken message with files is part of a voice conversation")]
    Voice,
}

/// A file's name, which is only ever shown: one component (no `/` or `\`),
/// not `.` or `..`, no control, line break, bidirectional or zero-width
/// character ([`crate::visible`]), no space at either end, at most
/// [`MAX_NAME_CHARS`] and [`MAX_NAME_BYTES`]. Refused rather than changed.
pub fn check_name(name: &str) -> Result<(), IncomingError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > MAX_NAME_BYTES
        || name.chars().count() > MAX_NAME_CHARS
        || name.contains(['/', '\\'])
        || name.chars().any(char::is_control)
        || crate::visible::has_hidden(name, false)
        || name.trim() != name
    {
        return Err(IncomingError::Name);
    }
    Ok(())
}

/// Whether a file of type `mime` named `name` is a photo: its extension
/// (after the last dot, with something before it) must be in
/// [`FILE_TYPES`] with exactly `mime`. Declared, not proven.
pub fn is_photo(mime: &str, name: &str) -> Result<bool, IncomingError> {
    let dot = name
        .rfind('.')
        .filter(|&at| at > 0)
        .ok_or(IncomingError::Type)?;
    FILE_TYPES
        .iter()
        .find(|(ext, typed, _)| ext.eq_ignore_ascii_case(&name[dot..]) && *typed == mime)
        .map(|(_, _, photo)| *photo)
        .ok_or(IncomingError::Type)
}

/// One file a message carries, declared before its bytes: its name, media
/// type and exact size, checked together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawFile")]
pub struct IncomingFile {
    pub name: String,
    pub mime: String,
    pub size: u64,
}

#[derive(Deserialize)]
struct RawFile {
    name: String,
    mime: String,
    size: u64,
}

impl TryFrom<RawFile> for IncomingFile {
    type Error = IncomingError;

    fn try_from(raw: RawFile) -> Result<Self, IncomingError> {
        IncomingFile::new(raw.name, raw.mime, raw.size)
    }
}

impl IncomingFile {
    pub fn new(name: String, mime: String, size: u64) -> Result<Self, IncomingError> {
        check_name(&name)?;
        if !is_voice_clip(&mime, &name) {
            is_photo(&mime, &name)?;
        }
        if size == 0 || size > MAX_FILE_BYTES {
            return Err(IncomingError::Size);
        }
        Ok(Self { name, mime, size })
    }

    /// Whether it is a voice clip, the file of a spoken turn.
    pub fn is_voice_clip(&self) -> bool {
        is_voice_clip(&self.mime, &self.name)
    }
}

/// A message with files from a device (`message.begin`): its text and the
/// files whose bytes follow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawBegin")]
pub struct Begin {
    pub conversation: crate::ids::ConversationId,
    pub text: String,
    pub files: Vec<IncomingFile>,
    /// A spoken turn (ADR 0085, proposed): `files` is one voice clip and
    /// `text` is empty.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub spoken: bool,
    /// The voice conversation a spoken turn is part of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice: Option<crate::voice::VoiceConversation>,
}

#[derive(Deserialize)]
struct RawBegin {
    conversation: crate::ids::ConversationId,
    text: String,
    #[serde(deserialize_with = "files")]
    files: Vec<IncomingFile>,
    #[serde(default)]
    spoken: bool,
    #[serde(default)]
    voice: Option<crate::voice::VoiceConversation>,
}

impl TryFrom<RawBegin> for Begin {
    type Error = IncomingError;

    fn try_from(raw: RawBegin) -> Result<Self, IncomingError> {
        check_spoken(raw.spoken, &raw.text, &raw.files, true)?;
        // A message with files is never a request for a summary
        if raw.voice.as_ref().is_some_and(|v| v.summary || !raw.spoken) {
            return Err(IncomingError::Voice);
        }
        Ok(Self {
            conversation: raw.conversation,
            text: raw.text,
            files: raw.files,
            spoken: raw.spoken,
            voice: raw.voice,
        })
    }
}

/// What a spoken message may carry, and that no other carries a voice
/// clip: spoken, one voice clip and no text, or (when `clip` is not
/// required, as on the plugin leg) text and no file.
pub fn check_spoken(
    spoken: bool,
    text: &str,
    files: &[IncomingFile],
    clip: bool,
) -> Result<(), IncomingError> {
    let clips = files.iter().filter(|f| f.is_voice_clip()).count();
    let fine = if !spoken {
        clips == 0
    } else if files.is_empty() {
        !clip && !text.is_empty()
    } else {
        files.len() == 1 && clips == 1 && text.is_empty()
    };
    if fine {
        Ok(())
    } else {
        Err(IncomingError::Spoken)
    }
}

/// A message's files: 1 to [`MAX_FILES`].
pub fn files<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<IncomingFile>, D::Error> {
    let files = Vec::<IncomingFile>::deserialize(d)?;
    if files.is_empty() || files.len() > MAX_FILES {
        return Err(serde::de::Error::custom(IncomingError::Count));
    }
    Ok(files)
}

/// A `message.in`'s files: none, or 1 to [`MAX_FILES`].
pub fn some_files<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<IncomingFile>, D::Error> {
    let files = Vec::<IncomingFile>::deserialize(d)?;
    if files.len() > MAX_FILES {
        return Err(serde::de::Error::custom(IncomingError::Count));
    }
    Ok(files)
}

/// One part of a file of the message being sent (`message.part`): its
/// bytes at `offset` in file number `file` (from 0) of message `message`,
/// the `message.begin`'s (device leg) or `message.in`'s (plugin leg) id.
/// Parts come in order, every byte once: the receiver refuses the whole
/// message at the first part that is not the next one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Part {
    pub message: MessageId,
    pub file: u8,
    pub offset: u64,
    pub data: PartData,
}

/// A part's bytes, 1 to [`MAX_PART_BYTES`], as unpadded base64url; its
/// length is checked before it is decoded.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PartData(Vec<u8>);

impl PartData {
    pub fn new(bytes: Vec<u8>) -> Result<Self, IncomingError> {
        if bytes.is_empty() || bytes.len() > MAX_PART_BYTES {
            return Err(IncomingError::Part);
        }
        Ok(Self(bytes))
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for PartData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A file's bytes stay out of logs.
        write!(f, "PartData({} bytes)", self.0.len())
    }
}

impl TryFrom<String> for PartData {
    type Error = IncomingError;

    fn try_from(data: String) -> Result<Self, IncomingError> {
        use base64::Engine as _;
        if data.is_empty() || data.len() > MAX_PART_BYTES.div_ceil(3) * 4 {
            return Err(IncomingError::Part);
        }
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(data.as_bytes())
            .map_err(|_| IncomingError::Part)?;
        Self::new(bytes)
    }
}

impl From<PartData> for String {
    fn from(data: PartData) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data.0)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_voice_clip_comes_only_in_a_spoken_message_and_alone() {
        let clip = || IncomingFile::new("turn.wav".into(), "audio/wav".into(), 10).unwrap();
        let photo = || IncomingFile::new("a.png".into(), "image/png".into(), 10).unwrap();
        assert!(clip().is_voice_clip() && !photo().is_voice_clip());
        // The type is exact, and belongs to its extension
        assert!(IncomingFile::new("turn.wav".into(), "audio/mpeg".into(), 10).is_err());
        assert!(IncomingFile::new("turn.mp3".into(), "audio/wav".into(), 10).is_err());
        let ok = |spoken, text: &str, files: &[IncomingFile], clip| {
            check_spoken(spoken, text, files, clip).is_ok()
        };
        assert!(ok(true, "", &[clip()], true));
        assert!(ok(false, "see", &[photo()], true));
        // Not spoken, a clip is refused; spoken, anything but one clip is
        assert!(!ok(false, "", &[clip()], true));
        assert!(!ok(true, "", &[photo()], true));
        assert!(!ok(true, "", &[clip(), clip()], true));
        assert!(!ok(true, "words too", &[clip()], true));
        // Words to answer aloud carry no file, on the plugin leg only
        assert!(ok(true, "Catch me up.", &[], false));
        assert!(!ok(true, "Catch me up.", &[], true));
        assert!(!ok(true, "", &[], false));
        let begin = |json: &str| serde_json::from_str::<Begin>(json);
        assert!(begin(r#"{"conversation":"c-1","text":"","files":[{"name":"t.wav","mime":"audio/wav","size":4}],"spoken":true}"#).is_ok());
        assert!(begin(r#"{"conversation":"c-1","text":"","files":[{"name":"t.wav","mime":"audio/wav","size":4}]}"#).is_err());
    }

    use super::*;

    fn file(name: &str, mime: &str, size: u64) -> Result<IncomingFile, IncomingError> {
        IncomingFile::new(name.into(), mime.into(), size)
    }

    #[test]
    fn a_file_is_checked_by_its_name_type_and_size() {
        assert!(file("Photo.JPG", "image/jpeg", 1).is_ok());
        assert!(file("report.pdf", "application/pdf", MAX_FILE_BYTES).is_ok());
        let pdf = "application/pdf";
        for (name, mime, size, error) in [
            ("a.pdf", pdf, MAX_FILE_BYTES + 1, IncomingError::Size),
            ("a.pdf", pdf, 0, IncomingError::Size),
            ("../a.pdf", pdf, 1, IncomingError::Name),
            ("a/b.pdf", pdf, 1, IncomingError::Name),
            ("a\\b.pdf", pdf, 1, IncomingError::Name),
            ("..", pdf, 1, IncomingError::Name),
            (" a.pdf", pdf, 1, IncomingError::Name),
            ("a\u{202e}.pdf", pdf, 1, IncomingError::Name),
            ("a.pdf", "image/png", 1, IncomingError::Type),
            ("page.html", "text/html", 1, IncomingError::Type),
            (".png", "image/png", 1, IncomingError::Type),
            ("noext", "text/plain", 1, IncomingError::Type),
        ] {
            assert_eq!(file(name, mime, size), Err(error), "{name}");
        }
        assert!(is_photo("image/png", "x.png").unwrap());
        assert!(!is_photo("text/plain", "x.txt").unwrap());
    }

    #[test]
    fn a_part_holds_at_most_one_chunk_of_canonical_base64url() {
        use base64::Engine as _;
        let encode = |n: usize| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vec![7; n]);
        assert!(PartData::try_from(encode(MAX_PART_BYTES)).is_ok());
        assert!(PartData::try_from(encode(MAX_PART_BYTES + 1)).is_err());
        assert!(PartData::try_from(String::new()).is_err());
        assert!(PartData::try_from("AA==".to_owned()).is_err());
        assert!(PartData::try_from("A+/B".to_owned()).is_err());
    }
}
