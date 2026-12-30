//! `host.update.verified_preview` and its answer (`docs/protocol.md`,
//! Verified previews): a host update preview that also carries what the host
//! established of the offered build's archive. Used only on a connection
//! whose device named [`HOST_UPDATE_VERIFIED_PREVIEW_V1`] in its `auth`; the
//! messages of [`host_update_v1`](crate::device::host_update_v1) are
//! unchanged by it.
//!
//! [`HOST_UPDATE_VERIFIED_PREVIEW_V1`]: crate::device::HOST_UPDATE_VERIFIED_PREVIEW_V1

use std::fmt;
use std::marker::PhantomData;

use serde::de::value::MapAccessDeserializer;
use serde::de::{DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::device::MAX_DEVICE_MESSAGE;
use crate::device::host_update_v1::{InterruptedSandbox, Interrupts, Preview, Track, string_enum};
use crate::envelope::{DecodeError, Envelope};
use crate::ids::MessageId;

/// The most bytes of a request, as for the other host update requests.
pub const MAX_REQUEST_BYTES: usize = 4096;
/// The most sandboxes one answer lists: a host with more services than this
/// is offered no update.
pub const MAX_SANDBOXES: usize = 256;

/// What a device asks to preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    /// The track the host follows: the only one an update can be confirmed
    /// for.
    Followed,
    /// This track, whichever one the host follows. Facts only.
    Release,
    Dev,
}

/// The body of `host.update.verified_preview`: the target, and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedPreviewRequest {
    #[serde(deserialize_with = "string_enum")]
    pub target: Target,
}

/// The body of `host.update.verified_previewed`: one newer build the host
/// checked. Every field is about that one build and that one check.
///
/// Reading one refuses fields that contradict each other
/// ([`VerifiedPreviewed::check`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Unchecked")]
pub struct VerifiedPreviewed {
    /// The `host.update.verified_preview` answered, and its `target`.
    pub of: MessageId,
    pub target: Target,
    /// The track the build was checked against.
    pub track: Track,
    /// The tag the build is published under.
    pub tag: String,
    /// The build number the enclos that runs states of itself. The host
    /// checked no archive for it.
    pub installed: u32,
    /// The build number of the checked archive.
    pub offered: u32,
    pub interrupts: Interrupts,
    pub archive: VerifiedArchive,
    /// Present for [`Target::Followed`] alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<Confirmation>,
}

/// What signed GitHub build provenance established of the offered archive,
/// the exact bytes the host downloaded. It says nothing of the enclos that
/// runs, of release notes, or of whether an update would succeed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedArchive {
    /// The archive's SHA-256: 64 lowercase hex digits.
    pub sha256: String,
    /// The commit it was built from: 40 lowercase hex digits.
    pub commit: String,
    /// Whose workflow of enclos signed it: the Release one or the Dev one.
    #[serde(deserialize_with = "string_enum")]
    pub workflow: Track,
    #[serde(deserialize_with = "string_enum")]
    pub platform: Platform,
}

/// The platforms a paired host update exists for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Platform {
    #[serde(rename = "x86_64-unknown-linux-musl")]
    LinuxX86_64,
    #[serde(rename = "aarch64-unknown-linux-musl")]
    LinuxAarch64,
}

/// What `host.update.confirm` takes, as in `host.update.previewed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmation {
    pub preview: Preview,
    /// For how many seconds the host keeps it.
    pub expires_in: u64,
}

/// [`VerifiedPreviewed`] as it is on the wire, before its fields are held
/// against each other.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unchecked {
    of: MessageId,
    #[serde(deserialize_with = "string_enum")]
    target: Target,
    #[serde(deserialize_with = "string_enum")]
    track: Track,
    tag: String,
    installed: u32,
    offered: u32,
    #[serde(deserialize_with = "object")]
    interrupts: UncheckedInterrupts,
    #[serde(deserialize_with = "object")]
    archive: VerifiedArchive,
    /// Absent or an object: `null` is neither.
    #[serde(default, deserialize_with = "some_object")]
    confirm: Option<Confirmation>,
}

/// [`Interrupts`] with each sandbox read from an object alone. The type
/// itself is version 1's, whose reading stays as it is.
#[derive(Deserialize)]
struct UncheckedInterrupts {
    bridge: bool,
    sandboxes: Vec<UncheckedSandbox>,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct UncheckedSandbox(#[serde(deserialize_with = "object")] InterruptedSandbox);

impl From<UncheckedInterrupts> for Interrupts {
    fn from(read: UncheckedInterrupts) -> Self {
        Self {
            bridge: read.bridge,
            sandboxes: read.sandboxes.into_iter().map(|read| read.0).collect(),
        }
    }
}

/// Reads a struct from a JSON object alone: a derived one also takes an
/// array of its fields in order. The object goes to `T` as it is read, so
/// that `T` still refuses a field given twice.
fn object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Object<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(Object(PhantomData))
}

/// [`object`] for a field that may be absent.
fn some_object<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    object(deserializer).map(Some)
}

impl TryFrom<Unchecked> for VerifiedPreviewed {
    type Error = &'static str;

    fn try_from(read: Unchecked) -> Result<Self, Self::Error> {
        let body = Self {
            of: read.of,
            target: read.target,
            track: read.track,
            tag: read.tag,
            installed: read.installed,
            offered: read.offered,
            interrupts: read.interrupts.into(),
            archive: read.archive,
            confirm: read.confirm,
        };
        body.check()?;
        Ok(body)
    }
}

impl VerifiedPreviewed {
    /// Whether the fields can all be of one checked build: the bridge calls
    /// it before it sends one, and reading one does.
    pub fn check(&self) -> Result<(), &'static str> {
        let asked = match self.target {
            Target::Followed => self.track,
            Target::Release => Track::Release,
            Target::Dev => Track::Dev,
        };
        if self.track != asked {
            return Err("the track is not the target asked for");
        }
        if self.archive.workflow != self.track {
            return Err("the archive is of another track");
        }
        if self.confirm.is_some() != (self.target == Target::Followed) {
            return Err("only a preview of the followed track can be confirmed");
        }
        if self.offered <= self.installed {
            return Err("the offered build is not newer");
        }
        let tagged = match self.track {
            Track::Release => is_release_tag(&self.tag),
            Track::Dev => self.tag == format!("dev-{}", self.offered),
        };
        if !tagged {
            return Err("the tag is not of the offered build");
        }
        if !is_hex(&self.archive.sha256, 64) || !is_hex(&self.archive.commit, 40) {
            return Err("invalid archive digest or commit");
        }
        if self.interrupts.sandboxes.len() > MAX_SANDBOXES {
            return Err("too many sandboxes");
        }
        Ok(())
    }
}

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// `vX.Y.Z`, each a number written as short as it can be, which also bounds
/// the tag's length.
fn is_release_tag(tag: &str) -> bool {
    let Some(version) = tag.strip_prefix('v') else {
        return false;
    };
    let mut parts = 0;
    version.split('.').all(|part| {
        parts += 1;
        part.parse::<u64>()
            .is_ok_and(|number| number.to_string() == part)
    }) && parts == 3
}

/// Reads a request again from its own bytes, once the shared decoder said
/// what it is: that one collapses a field given twice.
///
/// One over [`MAX_REQUEST_BYTES`] is refused by its id, so that the device
/// can tell which request it was.
pub(crate) fn recheck_request(bytes: &[u8]) -> Result<(), DecodeError> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(too_big(readable_id(bytes), MAX_REQUEST_BYTES));
    }
    recheck::<crate::device::FromDevice>(bytes)
}

/// The same for an answer.
pub(crate) fn recheck_answer(bytes: &[u8]) -> Result<(), DecodeError> {
    if bytes.len() > MAX_DEVICE_MESSAGE {
        return Err(too_big(None, MAX_DEVICE_MESSAGE));
    }
    recheck::<crate::device::ToDevice>(bytes)
}

fn recheck<B: DeserializeOwned>(bytes: &[u8]) -> Result<(), DecodeError> {
    match serde_json::from_slice::<Envelope<B>>(bytes) {
        Ok(_) => Ok(()),
        Err(error) => Err(DecodeError::Bad {
            id: readable_id(bytes),
            reason: error.to_string(),
        }),
    }
}

fn too_big(id: Option<String>, limit: usize) -> DecodeError {
    DecodeError::Bad {
        id,
        reason: format!("host update message exceeds {limit} bytes"),
    }
}

/// The id as the shared decoder reads it. That one has read these same bytes
/// before a recheck, so they are within its
/// [`MAX_MESSAGE_BYTES`](crate::envelope::MAX_MESSAGE_BYTES).
fn readable_id(bytes: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    Some(value.get("id")?.as_str()?.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{
        DEVICE_CAPABILITIES, FromDevice, HOST_CAPABILITIES, HOST_UPDATE_VERIFIED_PREVIEW_V1,
        ToDevice, decode_from_device, decode_to_device, host_update_v1,
    };
    use crate::envelope::encode_line;
    use crate::plugin::Capability;
    use serde_json::{Value, json};

    /// An answer as the wire holds it, for `target`.
    fn answer(target: &str) -> Value {
        let (track, tag) = match target {
            "release" => ("release", "v0.9.0"),
            _ => ("dev", "dev-9"),
        };
        let mut answer = json!({
            "v": 1, "id": "reply-1", "type": "host.update.verified_previewed",
            "of": "req-1", "target": target, "track": track, "tag": tag,
            "installed": 7, "offered": 9,
            "interrupts": {"bridge": true, "sandboxes": [{"sandbox": "home", "services": 3}]},
            "archive": {
                "sha256": "a".repeat(64), "commit": "b".repeat(40),
                "workflow": track, "platform": "x86_64-unknown-linux-musl",
            },
        });
        if target == "followed" {
            answer["confirm"] = json!({"preview": "opaque", "expires_in": 300});
        }
        answer
    }

    fn read(answer: &Value) -> Result<VerifiedPreviewed, DecodeError> {
        match decode_to_device(answer.to_string().as_bytes())?.body {
            ToDevice::HostUpdateVerifiedPreviewed(body) => Ok(body),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_verified_preview_names_a_target_and_no_other_fact() {
        for (word, target) in [
            ("followed", Target::Followed),
            ("release", Target::Release),
            ("dev", Target::Dev),
        ] {
            let request = format!(
                r#"{{"v":1,"id":"req-1","type":"host.update.verified_preview","target":"{word}"}}"#
            );
            let message = decode_from_device(request.as_bytes()).unwrap();
            assert_eq!(
                message.body,
                FromDevice::HostUpdateVerifiedPreview(VerifiedPreviewRequest { target })
            );
            assert_eq!(encode_line(&message), format!("{request}\n").as_bytes());
        }
        for fields in [
            "",
            r#","target":null"#,
            r#","target":"nightly""#,
            r#","target":"Dev""#,
            r#","target":{"dev":null}"#,
            r#","target":"dev","target":"release""#,
            r#","target":"dev","track":"dev""#,
            r#","target":"dev","sha256":"ab""#,
            r#","target":"followed","preview":"opaque""#,
        ] {
            let request =
                format!(r#"{{"v":1,"id":"r","type":"host.update.verified_preview"{fields}}}"#);
            assert!(
                matches!(
                    decode_from_device(request.as_bytes()),
                    Err(DecodeError::Bad { id: Some(id), .. }) if id == "r"
                ),
                "{fields}"
            );
        }
    }

    #[test]
    fn a_request_over_4096_bytes_is_refused_by_its_id() {
        let filled = |fields: &str, size: usize| {
            let request = format!(
                r#"{{"v":1,{fields}"type":"host.update.verified_preview","target":"dev"}}"#
            );
            let request = request.clone() + &" ".repeat(size - request.len());
            assert_eq!(request.len(), size);
            decode_from_device(request.as_bytes())
        };
        let named = r#""id":"req-1","#;
        assert_eq!(filled(named, 4096).unwrap().id.as_str(), "req-1");
        // Up to the most the shared decoder reads.
        for size in [4097, crate::envelope::MAX_MESSAGE_BYTES] {
            assert_eq!(
                filled(named, size),
                Err(DecodeError::Bad {
                    id: Some("req-1".to_owned()),
                    reason: "host update message exceeds 4096 bytes".to_owned(),
                }),
                "{size}"
            );
        }
        assert_eq!(
            filled(named, crate::envelope::MAX_MESSAGE_BYTES + 1),
            Err(DecodeError::TooBig)
        );
        for unreadable in ["", r#""id":null,"#, r#""id":7,"#, r#""id":["req-1"],"#] {
            assert!(
                matches!(
                    filled(unreadable, 4097),
                    Err(DecodeError::Bad { id: None, .. })
                ),
                "{unreadable}"
            );
        }
        let cut = format!(r#"{{"v":1,{named}"type":"host.update.verified_preview""#);
        assert!(matches!(
            decode_from_device((cut + &" ".repeat(4096)).as_bytes()),
            Err(DecodeError::NotJson(_))
        ));
        // Version 1's refusal stays as it was.
        let earlier = r#"{"v":1,"id":"req-1","type":"host.update.preview"}"#.to_owned();
        assert!(matches!(
            decode_from_device((earlier + &" ".repeat(4096)).as_bytes()),
            Err(DecodeError::Bad { id: None, .. })
        ));
    }

    #[test]
    fn an_answer_reads_back_as_written() {
        for (word, target, track) in [
            ("followed", Target::Followed, Track::Dev),
            ("release", Target::Release, Track::Release),
            ("dev", Target::Dev, Track::Dev),
        ] {
            let body = read(&answer(word)).unwrap();
            assert_eq!((body.target, body.track), (target, track));
            assert_eq!(body.archive.workflow, track);
            assert_eq!(body.archive.platform, Platform::LinuxX86_64);
            assert_eq!(body.confirm.is_some(), target == Target::Followed);
            let message = Envelope::new(
                MessageId::new("reply-1").unwrap(),
                ToDevice::HostUpdateVerifiedPreviewed(body),
            );
            let line = encode_line(&message);
            assert_eq!(decode_to_device(&line).unwrap(), message);
            assert_eq!(
                serde_json::from_slice::<Value>(&line).unwrap(),
                answer(word)
            );
        }
    }

    #[test]
    fn an_answer_whose_facts_are_not_of_one_build_is_refused() {
        // Each: the target, where the changed value is, and the value.
        for (target, at, value) in [
            ("release", "/target", json!("dev")),
            ("dev", "/target", json!("release")),
            // A named target cannot be passed off as the followed one, which
            // needs a token, nor the followed one as a named one.
            ("dev", "/target", json!("followed")),
            ("followed", "/target", json!("dev")),
            ("dev", "/track", json!("release")),
            ("followed", "/track", json!("release")),
            ("dev", "/archive/workflow", json!("release")),
            ("release", "/archive/workflow", json!("dev")),
            ("dev", "/tag", json!("dev-10")),
            ("dev", "/tag", json!("v0.9.0")),
            ("release", "/tag", json!("dev-9")),
            ("release", "/tag", json!("v0.9")),
            ("release", "/tag", json!("v0.9.0.1")),
            ("release", "/tag", json!("v0.09.0")),
            ("release", "/tag", json!("v0.+9.0")),
            ("release", "/tag", json!("v0.9.0-rc.1")),
            ("release", "/tag", json!(format!("v0.9.{}", "9".repeat(64)))),
            ("dev", "/offered", json!(10)),
            ("release", "/offered", json!(7)),
            ("release", "/installed", json!(9)),
            ("dev", "/archive/sha256", json!("a".repeat(63))),
            ("dev", "/archive/sha256", json!("A".repeat(64))),
            ("dev", "/archive/sha256", json!("")),
            ("dev", "/archive/sha256", Value::Null),
            ("dev", "/archive/commit", json!("b".repeat(41))),
            ("dev", "/archive/commit", json!("g".repeat(40))),
            ("dev", "/archive/platform", json!("aarch64-apple-darwin")),
            (
                "dev",
                "/archive/platform",
                json!({"x86_64-unknown-linux-musl": null}),
            ),
            ("dev", "/archive", Value::Null),
        ] {
            let mut changed = answer(target);
            *changed.pointer_mut(at).unwrap() = value.clone();
            assert!(
                matches!(read(&changed), Err(DecodeError::Bad { id: Some(_), .. })),
                "{target} {at} {value}"
            );
        }
        for field in [
            "of",
            "target",
            "track",
            "tag",
            "installed",
            "offered",
            "interrupts",
            "archive",
        ] {
            let mut without = answer("dev");
            without.as_object_mut().unwrap().remove(field).unwrap();
            assert!(read(&without).is_err(), "{field}");
        }
        for field in ["sha256", "commit", "workflow", "platform"] {
            let mut without = answer("dev");
            let archive = without["archive"].as_object_mut().unwrap();
            archive.remove(field).unwrap();
            assert!(read(&without).is_err(), "{field}");
        }
        // What the host does not establish has no field to be given in.
        for (at, field) in [
            ("", "release_notes"),
            ("", "installed_commit"),
            ("/archive", "version"),
        ] {
            let mut more = answer("dev");
            more.pointer_mut(at).unwrap()[field] = json!("x");
            assert!(read(&more).is_err(), "{field}");
        }
        let mut unconfirmable = answer("followed");
        unconfirmable.as_object_mut().unwrap().remove("confirm");
        assert!(read(&unconfirmable).is_err());

        let mut array_interrupts = answer("dev");
        array_interrupts["interrupts"] = json!([true, []]);
        assert_not_an_object(&array_interrupts);

        let mut array_sandbox = answer("dev");
        array_sandbox["interrupts"]["sandboxes"] = json!([["home", 1, null]]);
        assert_not_an_object(&array_sandbox);

        let mut active = answer("dev");
        active["interrupts"]["sandboxes"][0]["activity"] = json!(2);
        let sandboxes = read(&active).unwrap().interrupts.sandboxes;
        assert_eq!(sandboxes[0].activity, Some(2));

        let twice =
            answer("dev")
                .to_string()
                .replacen(r#""offered":9"#, r#""offered":8,"offered":9"#, 1);
        assert!(decode_to_device(twice.as_bytes()).is_err());
    }

    #[test]
    fn a_confirmation_is_an_object_for_the_followed_track_and_absent_for_a_named_one() {
        let confirm = json!({"preview": "opaque", "expires_in": 300});
        for target in ["release", "dev"] {
            let mut named = answer(target);
            assert!(named.get("confirm").is_none());
            assert_eq!(read(&named).unwrap().confirm, None, "{target}");
            named["confirm"] = Value::Null;
            assert_not_an_object(&named);
            named["confirm"] = confirm.clone();
            assert!(
                matches!(
                    read(&named),
                    Err(DecodeError::Bad { reason, .. }) if reason.contains("can be confirmed")
                ),
                "{target}"
            );
        }

        let mut followed = answer("followed");
        assert_eq!(followed["confirm"], confirm);
        assert_eq!(read(&followed).unwrap().confirm.unwrap().expires_in, 300);
        followed["confirm"] = Value::Null;
        assert_not_an_object(&followed);
        followed.as_object_mut().unwrap().remove("confirm");
        assert!(matches!(
            read(&followed),
            Err(DecodeError::Bad { reason, .. }) if reason.contains("can be confirmed")
        ));
    }

    #[test]
    fn an_archive_or_a_confirmation_is_not_read_from_an_array() {
        for target in ["followed", "release", "dev"] {
            let mut changed = answer(target);
            assert!(read(&changed).is_ok(), "{target}");
            // Its values in the order the struct declares them.
            let archive = &changed["archive"];
            changed["archive"] = json!([
                archive["sha256"],
                archive["commit"],
                archive["workflow"],
                archive["platform"],
            ]);
            assert_not_an_object(&changed);
        }
        let mut changed = answer("followed");
        changed["confirm"] = json!(["opaque", 300]);
        assert_not_an_object(&changed);
    }

    #[test]
    fn a_nested_field_given_twice_is_refused() {
        let text = answer("followed").to_string();
        assert!(decode_to_device(text.as_bytes()).is_ok());
        for (once, twice) in [
            (r#""expires_in":300"#, r#""expires_in":1,"expires_in":300"#),
            (
                r#""workflow":"dev""#,
                r#""workflow":"release","workflow":"dev""#,
            ),
            (r#""bridge":true"#, r#""bridge":false,"bridge":true"#),
            (r#""services":3"#, r#""services":1,"services":3"#),
        ] {
            let changed = text.replacen(once, twice, 1);
            assert_ne!(changed, text);
            assert!(decode_to_device(changed.as_bytes()).is_err(), "{once}");
        }
    }

    /// Refused for its shape, not for what its fields say.
    fn assert_not_an_object(answer: &Value) {
        let refused = read(answer);
        assert!(
            matches!(
                &refused,
                Err(DecodeError::Bad { id: Some(_), reason })
                    if reason.contains("expected an object")
            ),
            "{answer}: {refused:?}"
        );
    }

    #[test]
    fn an_answer_is_bounded() {
        let listing = |count: usize| {
            let mut answer = answer("dev");
            answer["interrupts"]["sandboxes"] =
                vec![json!({"sandbox": "home", "services": 1}); count].into();
            answer
        };
        assert!(read(&listing(MAX_SANDBOXES)).is_ok());
        assert!(read(&listing(MAX_SANDBOXES + 1)).is_err());
        let text = answer("dev").to_string();
        let filled = |size: usize| text.clone() + &" ".repeat(size - text.len());
        assert!(decode_to_device(filled(MAX_DEVICE_MESSAGE).as_bytes()).is_ok());
        assert!(decode_to_device(filled(MAX_DEVICE_MESSAGE + 1).as_bytes()).is_err());
    }

    /// Neither side of version 1 reads the new messages, and an earlier peer
    /// ignores the capability: serde gives it as an unknown one.
    #[test]
    fn earlier_peers_are_left_as_they_were() {
        let request = br#"{"v":1,"id":"r","type":"host.update.verified_preview","target":"dev"}"#;
        assert!(matches!(
            host_update_v1::decode_request(request),
            Err(DecodeError::UnknownType { .. })
        ));
        assert!(matches!(
            host_update_v1::decode_response(answer("dev").to_string().as_bytes()),
            Err(DecodeError::UnknownType { .. })
        ));

        let word = serde_json::to_value(Capability::HostUpdateVerifiedPreviewV1).unwrap();
        assert_eq!(word, HOST_UPDATE_VERIFIED_PREVIEW_V1);
        assert!(HOST_CAPABILITIES.contains(&HOST_UPDATE_VERIFIED_PREVIEW_V1));
        assert!(DEVICE_CAPABILITIES.contains(&Capability::HostUpdateVerifiedPreviewV1));
        let later: Capability =
            serde_json::from_value(json!("host.update.verified_preview.v2")).unwrap();
        assert_eq!(later, Capability::Unknown);
    }
}
