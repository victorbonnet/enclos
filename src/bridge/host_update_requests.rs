//! Paired host updates. Only confirmation can redeem an in-memory preview.
#[path = "host_update_service.rs"]
mod service;
use super::*;
use crate::bridge::host_updates::{
    self, HostUpdateAuthority, HostUpdateCandidate, HostUpdateCandidateRefusal, HostUpdatePreview,
    HostUpdateRefusal, SelectedTrackRefusal, SelectedTrackSnapshot,
};
use crate::build::archive::CheckedProvenance;
use crate::layout::{Layout, Os};
use crate::update::{
    coordinator::{Offered, SelectedTrack},
    offer,
    selection::{self, Selection},
};
use enclos_protocol::device::host_update_v1::{
    Interrupts, Preview, Previewed, Refusal, Track, TrackPreviewed, UpToDate,
};
use enclos_protocol::host_update_verified::{
    Confirmation, Platform, Target, VerifiedArchive, VerifiedPreviewed,
};
use service::Receipt;
pub use service::run_paired_update;
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(300);

/// Which reply an offered build is given in. A refusal and an up-to-date
/// answer are the same in both.
#[derive(Clone, Copy)]
enum Shape {
    /// Without the archive's facts, as every device reads it.
    V1,
    /// With them, for a device that named the capability.
    Verified,
}

/// Host-only result of the authority checks. A v1 reply leaves the
/// verification out. No evidence survives a refusal or a current-build
/// result.
struct PreviewResponse {
    reply: ToDevice,
    verification: PreviewVerification,
}

#[derive(Debug, PartialEq, Eq)]
enum PreviewVerification {
    Unavailable,
    ArchiveDigestAndSignedProvenanceChecked {
        digest: String,
        provenance: CheckedProvenance,
    },
}

impl PreviewResponse {
    fn unavailable(reply: ToDevice) -> Self {
        Self {
            reply,
            verification: PreviewVerification::Unavailable,
        }
    }

    /// `reply` offers a build, which the check that gave `digest` and
    /// `provenance` accepted.
    fn offered(
        reply: ToDevice,
        digest: String,
        provenance: CheckedProvenance,
        shape: Shape,
    ) -> Result<Self, Refusal> {
        let reply = match shape {
            Shape::V1 => reply,
            Shape::Verified => verified_reply(reply, &digest, &provenance)?,
        };
        if !fits_device(&reply) {
            return Err(Refusal::ImpactUnavailable);
        }
        Ok(Self {
            reply,
            verification: PreviewVerification::ArchiveDigestAndSignedProvenanceChecked {
                digest,
                provenance,
            },
        })
    }

    fn into_wire(self) -> ToDevice {
        // Host-only: a `Shape::Verified` reply already holds what it may say.
        drop(self.verification);
        self.reply
    }
}

/// The offer of a v1 `reply` with the facts of the archive it was checked
/// from. Facts that are not of one build are never sent.
fn verified_reply(
    reply: ToDevice,
    digest: &str,
    provenance: &CheckedProvenance,
) -> Result<ToDevice, Refusal> {
    let archive = VerifiedArchive {
        sha256: digest.to_owned(),
        commit: provenance.commit.clone(),
        workflow: match provenance.workflow {
            crate::build::Track::Release => Track::Release,
            crate::build::Track::Dev => Track::Dev,
        },
        platform: match provenance.target.as_str() {
            "x86_64-unknown-linux-musl" => Platform::LinuxX86_64,
            "aarch64-unknown-linux-musl" => Platform::LinuxAarch64,
            _ => return Err(Refusal::Internal),
        },
    };
    let body = match reply {
        ToDevice::HostUpdatePreviewed(offer) => VerifiedPreviewed {
            of: offer.of,
            target: Target::Followed,
            track: offer.track,
            tag: offer.tag,
            installed: offer.installed,
            offered: offer.offered,
            interrupts: offer.interrupts,
            archive,
            confirm: Some(Confirmation {
                preview: offer.preview,
                expires_in: offer.expires_in,
            }),
        },
        ToDevice::HostUpdateTrackPreviewed(offer) => VerifiedPreviewed {
            of: offer.of,
            target: match offer.track {
                Track::Release => Target::Release,
                Track::Dev => Target::Dev,
            },
            track: offer.track,
            tag: offer.tag,
            installed: offer.installed,
            offered: offer.offered,
            interrupts: offer.interrupts,
            archive,
            confirm: None,
        },
        _ => return Err(Refusal::Internal),
    };
    body.check().map_err(|_| Refusal::Internal)?;
    Ok(ToDevice::HostUpdateVerifiedPreviewed(body))
}

/// The host update capabilities announced to the host's person on a host
/// that can update, given what the device's `auth` named.
pub(super) fn capabilities(device: &[Capability]) -> Vec<String> {
    use enclos_protocol::device::{
        HOST_UPDATE, HOST_UPDATE_TRACK_PREVIEW, HOST_UPDATE_VERIFIED_PREVIEW_V1,
    };
    let mut words = vec![HOST_UPDATE, HOST_UPDATE_TRACK_PREVIEW];
    if device.contains(&Capability::HostUpdateVerifiedPreviewV1) {
        words.push(HOST_UPDATE_VERIFIED_PREVIEW_V1);
    }
    words.into_iter().map(str::to_owned).collect()
}

#[derive(PartialEq, Eq)]
struct Binding {
    selection: Selection,
    tag: String,
    installed: u32,
    offered: u32,
    provenance: CheckedProvenance,
    digest: String,
    interrupts: Interrupts,
}

pub(super) struct Held {
    device: String,
    person: String,
    noise_key: Vec<u8>,
    device_key: Vec<u8>,
    token: Preview,
    expires: Instant,
    binding: Binding,
}

impl Held {
    fn matches(&self, device: &Device, token: &Preview) -> bool {
        self.device == device.id
            && self.person == device.person
            && self.noise_key == device.noise_key
            && self.device_key == device.device_key
            && &self.token == token
    }

    fn consume(
        slot: &mut Option<Self>,
        device: &Device,
        token: &Preview,
        current: &Binding,
        now: Instant,
    ) -> bool {
        let Some(held) = slot.as_ref() else {
            return false;
        };
        if held.expires <= now {
            *slot = None;
            return false;
        }
        if !held.matches(device, token) {
            return false;
        }
        slot.take().is_some_and(|held| &held.binding == current)
    }
}

/// What the lookup and the check of one track established. Nothing of it
/// comes from a device but the choice of the track.
struct Facts {
    track: SelectedTrack,
    installed: u32,
    tag: String,
    /// None when the track's newest build is not newer than the one running.
    offer: Option<Offer>,
}

struct Offer {
    build: u32,
    digest: String,
    interrupts: Interrupts,
    provenance: CheckedProvenance,
}

fn wire_track(track: SelectedTrack) -> Track {
    match track {
        SelectedTrack::Release => Track::Release,
        SelectedTrack::Dev => Track::Dev,
    }
}

enum Outcome {
    Current {
        selection: Selection,
        installed: u32,
        tag: String,
    },
    Offer(Binding),
}

// Respect the host's lookup opt-out before opening any network connection.
// The bridge must never wait on a FIFO or create a missing config file.
fn lookup_enabled(layout: &Layout) -> Option<bool> {
    use rustix::fs::OFlags;
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    const LIMIT: u64 = 256 * 1024;
    let file = std::fs::File::options()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(layout.config_file())
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    if file.take(LIMIT + 1).read_to_string(&mut text).ok()? as u64 > LIMIT {
        return None;
    }
    match text.parse::<toml::Table>().ok()?.get("enclos_releases") {
        None => Some(true),
        Some(value) => value.as_bool(),
    }
}

fn produce(layout: &Layout) -> Result<Outcome, Refusal> {
    refresh(layout).map(|(outcome, _)| outcome)
}

fn refresh(layout: &Layout) -> Result<(Outcome, crate::update::coordinator::Candidate), Refusal> {
    refresh_with(layout, Host::Running, offer::download, || impact(layout))
}

enum Host {
    Running,
    #[cfg(all(test, target_os = "linux", feature = "test-simulated-host"))]
    Fixture(u32),
}

impl Host {
    /// The build number the running enclos is marked with.
    fn installed(&self) -> Result<u32, Refusal> {
        match self {
            Host::Running => Ok(crate::build::Build::this()
                .ok_or(Refusal::UnmarkedBuild)?
                .number),
            #[cfg(all(test, target_os = "linux", feature = "test-simulated-host"))]
            Host::Fixture(number) => Ok(*number),
        }
    }
}

/// The newest publication of `track`, unless the host turned lookups off.
fn discover(
    layout: &Layout,
    track: SelectedTrack,
    download: impl FnOnce(SelectedTrack) -> Result<offer::Download, offer::Failure>,
) -> Result<offer::Download, Refusal> {
    if lookup_enabled(layout) != Some(true) {
        return Err(Refusal::HostNotReady);
    }
    let download = download(track).map_err(|e| match e {
        offer::Failure::Offline => Refusal::SourceUnavailable,
        offer::Failure::Invalid => Refusal::PublicationInvalid,
        offer::Failure::Empty => Refusal::NothingPublished,
        offer::Failure::Unsupported => Refusal::Unsupported,
    })?;
    // NotNewer follows authentication but does not carry the checked number.
    // Require the very same canonical Dev filename even on that path.
    if track == SelectedTrack::Dev {
        let prefix = format!("enclos-v1-{}-", download.tag);
        if !download
            .candidate
            .archive
            .get(10..)
            .is_some_and(|name| name.starts_with(prefix.as_bytes()))
        {
            return Err(Refusal::PublicationInvalid);
        }
    }
    Ok(download)
}

/// The facts of a track a device named. The host's stored selection plays no
/// part: it is neither read nor changed, and what is found is checked against
/// `track` by the same production verifier. The checked bytes are dropped
/// here, so nothing can stage them.
fn inspect_track(layout: &Layout, track: SelectedTrack) -> Result<Facts, Refusal> {
    inspect_track_with(layout, Host::Running, track, offer::download, || {
        impact(layout)
    })
}

fn inspect_track_with(
    layout: &Layout,
    host: Host,
    track: SelectedTrack,
    download: impl FnOnce(SelectedTrack) -> Result<offer::Download, offer::Failure>,
    impact: impl FnOnce() -> Option<Interrupts>,
) -> Result<Facts, Refusal> {
    let installed = host.installed()?;
    let download = discover(layout, track, download)?;
    let candidate = HostUpdateCandidate {
        candidate: download.candidate,
        offer: download.offer,
        selected: track,
    };
    let checked = match host {
        Host::Running => host_updates::check_candidate(&candidate),
        #[cfg(all(test, target_os = "linux", feature = "test-simulated-host"))]
        Host::Fixture(_) => candidate.check_preview_fixture(installed),
    }
    .map_err(|_| Refusal::BuildRefused)?;
    establish(track, installed, download.tag, checked, impact)
}

fn refresh_with(
    layout: &Layout,
    host: Host,
    download: impl FnOnce(SelectedTrack) -> Result<offer::Download, offer::Failure>,
    impact: impl FnOnce() -> Option<Interrupts>,
) -> Result<(Outcome, crate::update::coordinator::Candidate), Refusal> {
    let installed = host.installed()?;
    let snapshot =
        SelectedTrackSnapshot::read(layout).map_err(|_| Refusal::SelectionUnavailable)?;
    let selection = snapshot.selection();
    let download = discover(layout, selection.track, download)?;
    let tag = download.tag;
    let (checked, candidate) = match host {
        Host::Running => snapshot.check_retaining(download.candidate, download.offer),
        #[cfg(all(test, target_os = "linux", feature = "test-simulated-host"))]
        Host::Fixture(_) => {
            snapshot.check_preview_fixture(download.candidate, download.offer, installed)
        }
    }
    .map_err(|e| match e {
        SelectedTrackRefusal::SelectionChanged => Refusal::SelectionChanged,
        SelectedTrackRefusal::SelectionUnread(_) => Refusal::SelectionUnavailable,
        SelectedTrackRefusal::Check(_) => Refusal::BuildRefused,
    })?;
    Ok((
        finish(selection, installed, tag, checked.preview, impact)?,
        candidate,
    ))
}

fn finish(
    selection: Selection,
    installed: u32,
    tag: String,
    checked: HostUpdatePreview,
    impact: impl FnOnce() -> Option<Interrupts>,
) -> Result<Outcome, Refusal> {
    let facts = establish(selection.track, installed, tag, checked, impact)?;
    Ok(match facts.offer {
        None => Outcome::Current {
            selection,
            installed,
            tag: facts.tag,
        },
        Some(offer) => Outcome::Offer(Binding {
            selection,
            installed,
            offered: offer.build,
            tag: facts.tag,
            digest: offer.digest,
            interrupts: offer.interrupts,
            provenance: offer.provenance,
        }),
    })
}

/// Holds what the verifier said against the track asked for, the tag found
/// and the build that runs. Anything that does not match is refused.
fn establish(
    track: SelectedTrack,
    installed: u32,
    tag: String,
    checked: HostUpdatePreview,
    impact: impl FnOnce() -> Option<Interrupts>,
) -> Result<Facts, Refusal> {
    let offer = match checked {
        HostUpdatePreview::CandidateRefused(HostUpdateCandidateRefusal::NotNewer) => None,
        HostUpdatePreview::CandidateRefused(_) => return Err(Refusal::BuildRefused),
        HostUpdatePreview::CandidateVerified(summary) => {
            let build = summary.builds.candidate;
            let same_publication = match (track, &summary.offer) {
                (SelectedTrack::Release, Offered::Release(checked)) => *checked == tag,
                (SelectedTrack::Dev, Offered::Dev) => tag == format!("dev-{build}"),
                _ => false,
            };
            if summary.builds.installed != installed
                || !summary.builds.newer()
                || !same_publication
                || summary.provenance.workflow != track.track()
            {
                return Err(Refusal::PublicationInvalid);
            }
            Some(Offer {
                build,
                digest: summary.digest,
                interrupts: impact().ok_or(Refusal::ImpactUnavailable)?,
                provenance: summary.provenance,
            })
        }
    };
    Ok(Facts {
        track,
        installed,
        tag,
        offer,
    })
}

#[cfg(target_os = "linux")]
fn impact(layout: &Layout) -> Option<Interrupts> {
    use crate::service::{ServiceManager, ServiceStatus, systemd::Systemd};
    let manager = Systemd::for_user(layout.units_dir());
    let prefix = format!("enclos.{}.", layout.install_id().ok()?);
    let labels = manager.installed(&prefix).ok()?;
    if labels.len() > 256 {
        return None;
    }
    let bridge_name = format!("{prefix}bridge");
    let bridge = labels.iter().find(|l| l.as_str() == bridge_name)?;
    let binary = std::env::current_exe().ok()?;
    if manager
        .update_other_install(layout, &binary)
        .ok()?
        .is_some()
    {
        return None;
    }
    let units = manager.update_inventory(layout, &binary, &labels).ok()?;
    if !units.get(&bridge_name)?.running
        || !matches!(manager.status(bridge).ok()?, ServiceStatus::Running{pid} if pid==std::process::id())
    {
        return None;
    }
    interruptions(
        &prefix,
        units
            .iter()
            .map(|(name, unit)| (name.as_str(), unit.running)),
    )
}

fn interruptions<'a>(
    prefix: &str,
    units: impl IntoIterator<Item = (&'a str, bool)>,
) -> Option<Interrupts> {
    use enclos_protocol::device::host_update_v1::InterruptedSandbox;
    let mut counts = std::collections::BTreeMap::new();
    let mut bridge = false;
    for (name, running) in units {
        if !running {
            continue;
        }
        let suffix = name.strip_prefix(prefix)?;
        if suffix == "bridge" {
            bridge = true;
            continue;
        }
        let (sandbox, service) = suffix.split_once('.')?;
        if service.is_empty() {
            return None;
        }
        let sandbox = sandbox.parse::<crate::model::sandbox::SandboxName>().ok()?;
        *counts.entry(sandbox.to_string()).or_insert(0) += 1;
    }
    if !bridge {
        return None;
    }
    Some(Interrupts {
        bridge: true,
        sandboxes: counts
            .into_iter()
            .map(|(sandbox, services)| InterruptedSandbox {
                sandbox,
                services,
                activity: None,
            })
            .collect(),
    })
}

#[cfg(not(target_os = "linux"))]
fn impact(_: &Layout) -> Option<Interrupts> {
    None
}

#[cfg(target_os = "linux")]
use crate::update::coordinator::adapters::snapshot::update::paired_ready;
#[cfg(not(target_os = "linux"))]
fn paired_ready(_: &Layout) -> bool {
    false
}

fn ready(layout: &Layout) -> bool {
    ready_with(layout, || {
        use std::os::unix::fs::PermissionsExt;
        crate::build::Build::this().is_some()
            && matches!(std::env::consts::ARCH, "x86_64" | "aarch64")
            && lookup_enabled(layout) == Some(true)
            && selection::read(layout).is_ok()
            && std::fs::metadata(service::LAUNCHER)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            && impact(layout).is_some()
    })
}

pub(super) fn ready_with(layout: &Layout, platform_ready: impl FnOnce() -> bool) -> bool {
    paired_ready(layout) && platform_ready()
}

impl Hub {
    /// Whether this host can take a paired update, read now and never kept.
    pub(super) fn host_update_ready(&self) -> bool {
        #[cfg(test)]
        if let Some(platform) = *self
            .host_update_platform
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
        {
            return ready_with(&self.layout, || platform);
        }
        ready(&self.layout)
    }

    pub(super) fn can_update(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        os: Os,
        ready: impl FnOnce() -> bool,
    ) -> bool {
        os == Os::Linux && self.host_authority(store, device, person).is_ok() && ready()
    }

    fn confirm_with<T>(
        &self,
        caller: (&Store, &Device, &str),
        operation: &MessageId,
        token: &Preview,
        refresh: impl FnOnce(&Layout) -> Result<(Outcome, T), Refusal>,
        launch: impl FnOnce(&Receipt, &Binding, T) -> std::io::Result<()>,
    ) -> Result<(), (ErrorCode, String)> {
        let (store, device, person) = caller;
        let conflict = || {
            (
                ErrorCode::Conflict,
                "Request a fresh host update preview.".to_owned(),
            )
        };
        self.host_authority(store, device, person)?;
        let mut slot = self.host_preview.try_lock().map_err(|_| {
            (
                ErrorCode::Busy,
                "Another host request is in progress.".into(),
            )
        })?;
        if !slot
            .as_ref()
            .is_some_and(|held| held.matches(device, token))
        {
            return Err(conflict());
        }
        // Spend a matching token even when discovery or a later check fails.
        let mut held = slot.take();
        if held.as_ref().is_none_or(|h| h.expires <= Instant::now()) {
            return Err(conflict());
        }
        if !paired_ready(&self.layout) {
            return Err(conflict());
        }
        let refreshed = refresh(&self.layout);
        self.host_authority(store, device, person)?;
        let Ok((Outcome::Offer(binding), payload)) = refreshed else {
            return Err(conflict());
        };
        if selection::read(&self.layout) != Ok(binding.selection)
            || !Held::consume(&mut held, device, token, &binding, Instant::now())
        {
            return Err(conflict());
        }
        let receipt = Receipt::for_device(&self.layout, device, operation);
        receipt.claim().map_err(|err| {
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                conflict()
            } else {
                (
                    ErrorCode::Internal,
                    "Could not record the host operation.".into(),
                )
            }
        })?;
        let unconfirmed = || {
            (
                ErrorCode::Unconfirmed,
                "Check the host update status.".into(),
            )
        };
        launch(&receipt, &binding, payload).map_err(|_| unconfirmed())?;
        self.host_authority(store, device, person)
            .map_err(|_| unconfirmed())
    }

    pub(super) fn host_operation(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        of: MessageId,
        operation: MessageId,
        preview: Option<Preview>,
    ) -> ToDevice {
        let answer = || {
            self.host_authority(store, device, person)?;
            if Os::current() != Os::Linux {
                return Err((ErrorCode::Unsupported, "Host updates require Linux.".into()));
            }
            if let Some(token) = preview {
                self.confirm_with(
                    (store, device, person),
                    &operation,
                    &token,
                    refresh,
                    |receipt, binding, candidate| {
                        receipt.stage_and_launch(
                            device,
                            &operation,
                            binding,
                            &candidate.archive,
                            &candidate.provenance,
                            || receipt.launch(&self.layout),
                        )
                    },
                )?;
            }
            Ok(ToDevice::HostUpdateState {
                of: of.clone(),
                state: Receipt::for_device(&self.layout, device, &operation).state(),
                operation,
            })
        };
        answer().unwrap_or_else(|(code, message)| {
            ToDevice::Error(ErrorBody {
                of: Some(of),
                code,
                message,
            })
        })
    }

    pub(super) fn host_update_preview(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        of: MessageId,
    ) -> ToDevice {
        self.preview_with(store, device, person, of, Os::current(), produce)
    }

    /// Answers for the track the device names, whichever one the host follows.
    pub(super) fn host_update_track_preview(
        &self,
        caller: (&Store, &Device, &str),
        of: MessageId,
        track: Track,
    ) -> ToDevice {
        self.track_preview_with(caller, of, Os::current(), track, inspect_track)
    }

    /// Either preview, with the archive's facts. The same authority, lookup
    /// and token as the preview it stands for, on a host that is wholly ready
    /// before the lookup and after it. `negotiated` is whether this
    /// connection was told of the capability when it authenticated; without
    /// it nothing is looked up and no token held is dropped.
    pub(super) fn host_update_verified_preview(
        &self,
        caller: (&Store, &Device, &str),
        of: MessageId,
        target: Target,
        negotiated: bool,
    ) -> ToDevice {
        if !negotiated {
            return ToDevice::Error(ErrorBody {
                of: Some(of),
                code: ErrorCode::Unsupported,
                message: "This connection did not negotiate host.update.verified_preview.v1."
                    .to_owned(),
            });
        }
        let os = Os::current();
        let named = |track| {
            self.track_preview_as(
                caller,
                of.clone(),
                os,
                track,
                Shape::Verified,
                inspect_track,
            )
        };
        match target {
            Target::Followed => self.preview_as(caller, of, os, Shape::Verified, produce),
            Target::Release => named(Track::Release),
            Target::Dev => named(Track::Dev),
        }
        .into_wire()
    }

    /// The gates of [`Self::preview_with`], apart from the stored selection,
    /// which has no part in the answer. No token is made, and the one held
    /// for an earlier preview is dropped as any other preview drops it, so
    /// none can be confirmed once these facts are shown.
    fn track_preview_with(
        &self,
        caller: (&Store, &Device, &str),
        of: MessageId,
        os: Os,
        track: Track,
        prepare: impl FnOnce(&Layout, SelectedTrack) -> Result<Facts, Refusal>,
    ) -> ToDevice {
        self.track_preview_response(caller, of, os, track, prepare)
            .into_wire()
    }

    fn track_preview_response(
        &self,
        caller: (&Store, &Device, &str),
        of: MessageId,
        os: Os,
        track: Track,
        prepare: impl FnOnce(&Layout, SelectedTrack) -> Result<Facts, Refusal>,
    ) -> PreviewResponse {
        self.track_preview_as(caller, of, os, track, Shape::V1, prepare)
    }

    fn track_preview_as(
        &self,
        caller: (&Store, &Device, &str),
        of: MessageId,
        os: Os,
        track: Track,
        shape: Shape,
        prepare: impl FnOnce(&Layout, SelectedTrack) -> Result<Facts, Refusal>,
    ) -> PreviewResponse {
        let answer = || {
            self.preview_authority(caller, os)?;
            let mut slot = self.host_preview.try_lock().map_err(|_| Refusal::Busy)?;
            *slot = None;
            if !self.preview_ready(shape) {
                return Err(Refusal::HostNotReady);
            }
            let asked = match track {
                Track::Release => SelectedTrack::Release,
                Track::Dev => SelectedTrack::Dev,
            };
            let result = prepare(&self.layout, asked);
            let facts = self.still_allowed(caller, os, shape, result)?;
            if facts.track != asked {
                return Err(Refusal::Internal);
            }
            let of = of.clone();
            let track = wire_track(facts.track);
            let Some(offer) = facts.offer else {
                return Ok(PreviewResponse::unavailable(ToDevice::HostUpdateUpToDate(
                    UpToDate {
                        of,
                        track,
                        installed: facts.installed,
                        newest: facts.tag,
                    },
                )));
            };
            let reply = ToDevice::HostUpdateTrackPreviewed(TrackPreviewed {
                of,
                track,
                tag: facts.tag,
                installed: facts.installed,
                offered: offer.build,
                interrupts: offer.interrupts,
            });
            PreviewResponse::offered(reply, offer.digest, offer.provenance, shape)
        };
        answer().unwrap_or_else(|reason| {
            PreviewResponse::unavailable(ToDevice::HostUpdatePreviewRefused { of, reason })
        })
    }

    /// Whether the host may look a build up for a reply of `shape` now. The
    /// facts need all that announcing them needed; the earlier previews say
    /// what is missing as they come to it.
    fn preview_ready(&self, shape: Shape) -> bool {
        match shape {
            Shape::V1 => paired_ready(&self.layout),
            Shape::Verified => self.host_update_ready(),
        }
    }

    /// What the lookup `found`, if it may still be told once it ends: the
    /// authority is read again, and for the archive's facts the readiness
    /// too. Readiness is the slower to read, so authority comes after it. A
    /// lookup's own refusal is kept, which says more than `HostNotReady`.
    fn still_allowed<T>(
        &self,
        caller: (&Store, &Device, &str),
        os: Os,
        shape: Shape,
        found: Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        let ready = match shape {
            Shape::V1 => true,
            Shape::Verified => found.is_ok() && self.host_update_ready(),
        };
        self.preview_authority(caller, os)?;
        let found = found?;
        if !ready {
            return Err(Refusal::HostNotReady);
        }
        Ok(found)
    }

    fn preview_authority(
        &self,
        (store, device, person): (&Store, &Device, &str),
        os: Os,
    ) -> Result<(), Refusal> {
        let authority = match self.host_authority(store, device, person) {
            Ok(()) => HostUpdateAuthority::HostPerson,
            Err((ErrorCode::NotAllowed, _)) => HostUpdateAuthority::NotAllowed,
            Err(_) => HostUpdateAuthority::Unread,
        };
        host_updates::preview_allowed(os, authority).map_err(|e| match e {
            HostUpdateRefusal::NotAllowed => Refusal::NotAllowed,
            HostUpdateRefusal::AuthorityUnread => Refusal::AuthorityUnavailable,
            _ => Refusal::Unsupported,
        })
    }

    fn preview_with(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        of: MessageId,
        os: Os,
        prepare: impl FnOnce(&Layout) -> Result<Outcome, Refusal>,
    ) -> ToDevice {
        self.preview_response(store, device, person, of, os, prepare)
            .into_wire()
    }

    fn preview_response(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        of: MessageId,
        os: Os,
        prepare: impl FnOnce(&Layout) -> Result<Outcome, Refusal>,
    ) -> PreviewResponse {
        self.preview_as((store, device, person), of, os, Shape::V1, prepare)
    }

    fn preview_as(
        &self,
        caller: (&Store, &Device, &str),
        of: MessageId,
        os: Os,
        shape: Shape,
        prepare: impl FnOnce(&Layout) -> Result<Outcome, Refusal>,
    ) -> PreviewResponse {
        let (_, device, _) = caller;
        let answer = || {
            self.preview_authority(caller, os)?;
            let mut slot = self.host_preview.try_lock().map_err(|_| Refusal::Busy)?;
            *slot = None;
            if !self.preview_ready(shape) {
                return Err(Refusal::HostNotReady);
            }
            let result = prepare(&self.layout);
            let outcome = self.still_allowed(caller, os, shape, result)?;
            let selected = match &outcome {
                Outcome::Offer(b) => b.selection,
                Outcome::Current { selection, .. } => *selection,
            };
            if selection::read(&self.layout).map_err(|_| Refusal::SelectionUnavailable)? != selected
            {
                return Err(Refusal::SelectionChanged);
            }
            let track = wire_track(selected.track);
            match outcome {
                Outcome::Current { installed, tag, .. } => Ok(PreviewResponse::unavailable(
                    ToDevice::HostUpdateUpToDate(UpToDate {
                        of: of.clone(),
                        installed,
                        track,
                        newest: tag,
                    }),
                )),
                Outcome::Offer(binding) => {
                    let mut random = [0; 32];
                    getrandom::fill(&mut random).map_err(|_| Refusal::Internal)?;
                    let token = Preview::try_from(crate::policy::sha256_hex(&random))
                        .map_err(|_| Refusal::Internal)?;
                    let reply = Previewed {
                        of: of.clone(),
                        track,
                        installed: binding.installed,
                        offered: binding.offered,
                        tag: binding.tag.clone(),
                        interrupts: binding.interrupts.clone(),
                        expires_in: TTL.as_secs(),
                        preview: token.clone(),
                    };
                    // Before the token is held: one that is not sent is not kept.
                    let response = PreviewResponse::offered(
                        ToDevice::HostUpdatePreviewed(reply),
                        binding.digest.clone(),
                        binding.provenance.clone(),
                        shape,
                    )?;
                    *slot = Some(Held {
                        device: device.id.clone(),
                        person: device.person.clone(),
                        noise_key: device.noise_key.clone(),
                        device_key: device.device_key.clone(),
                        token,
                        expires: Instant::now() + TTL,
                        binding,
                    });
                    Ok(response)
                }
            }
        };
        answer().unwrap_or_else(|reason| {
            PreviewResponse::unavailable(ToDevice::HostUpdatePreviewRefused { of, reason })
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "host_update_track_tests.rs"]
mod track_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "host_update_verified_tests.rs"]
mod verified_tests;

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::super::connection_end_tests::{PERSON, bridge, paired};
    use super::*;
    use crate::bridge::host_updates::HostUpdateSummary;
    use crate::update::coordinator::Builds;
    use enclos_protocol::device::host_update_v1::State;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn durable_claim_and_outcomes_survive_reopening() {
        use crate::update::coordinator::SourceRequirements;
        use crate::update::host::{Outcome as End, Replacement};
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let device = store.device(&phone.id).unwrap().unwrap();
        let layout = &bridge.hub.layout;
        std::fs::create_dir_all(layout.data()).unwrap();
        std::fs::set_permissions(layout.data(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let replacement = Replacement {
            builds: Builds {
                installed: 7,
                candidate: 9,
            },
            digest: "a".repeat(64),
            source: SourceRequirements {
                repository: "r".into(),
                workflow: "w".into(),
                reference: "f".into(),
            },
        };
        for (i, (end, expected)) in [
            (
                End::Updated {
                    update: replacement.clone(),
                    notes: vec![],
                },
                State::Updated,
            ),
            (
                End::Restored {
                    failure: "x".into(),
                    notes: vec![],
                },
                State::Restored,
            ),
            (End::Refused { why: "x".into() }, State::Failed),
            (End::Recovered { notes: vec![] }, State::Failed),
            (
                End::RestoredUnconfirmed {
                    failure: None,
                    notes: vec![],
                },
                State::Unknown,
            ),
            (
                End::Unfinished {
                    failure: None,
                    why: "x".into(),
                },
                State::Unknown,
            ),
            (
                End::AlreadyEnded {
                    done: true,
                    update: replacement.clone(),
                    notes: vec![],
                },
                State::Unknown,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let op = MessageId::new(format!("op-{i}")).unwrap();
            let open = || Receipt::for_device(layout, &device, &op);
            assert_eq!(open().state(), State::Unknown);
            open().claim().unwrap();
            assert!(open().claim().is_err());
            assert_eq!(open().state(), State::Unknown);
            open().record(&end).unwrap();
            assert_eq!(open().state(), expected);
            assert!(open().claim().is_err());
        }
    }

    #[test]
    fn only_a_ready_authorized_linux_host_announces_updates() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let device = store.device(&phone.id).unwrap().unwrap();
        let supports = |os, ready| bridge.hub.can_update(&store, &device, PERSON, os, || ready);
        assert!(supports(Os::Linux, true));
        assert!(!supports(Os::Linux, false));
        assert!(!supports(Os::MacOs, true));
        store.set_host("other@example.org").unwrap();
        assert!(!supports(Os::Linux, true));
    }

    #[test]
    fn disabled_or_unreadable_lookup_never_defaults_to_enabled() {
        let folder = tempfile::tempdir().unwrap();
        let layout = Layout::at(folder.path());
        assert_eq!(lookup_enabled(&layout), None);
        assert!(!layout.config_file().exists());
        for (text, expected) in [
            ("", Some(true)),
            ("enclos_releases=false", Some(false)),
            ("enclos_releases=42", None),
            ("[", None),
        ] {
            std::fs::write(layout.config_file(), text).unwrap();
            assert_eq!(lookup_enabled(&layout), expected);
        }
    }

    #[test]
    fn only_running_services_count_and_unknown_scope_fails_closed() {
        let bridge = ("install.bridge", true);
        let work = ("install.work.proxy", true);
        let result = interruptions(
            "install.",
            [
                bridge,
                work,
                ("install.work.gateway", true),
                ("install.idle.proxy", false),
            ],
        )
        .unwrap();
        assert_eq!(result.sandboxes.len(), 1);
        assert_eq!(result.sandboxes[0].sandbox, "work");
        assert_eq!(result.sandboxes[0].services, 2);
        assert_eq!(result.sandboxes[0].activity, None);
        assert!(interruptions("install.", [work]).is_none());
        assert!(interruptions("install.", [bridge, ("other.lab.proxy", true)]).is_none());
        assert!(interruptions("install.", [bridge, ("install.unknown", true)]).is_none());
    }

    pub(super) fn prepared(
        selection: Selection,
        number: u32,
        readable: bool,
    ) -> Result<Outcome, Refusal> {
        finish(
            selection,
            7,
            "dev-9".into(),
            HostUpdatePreview::CandidateVerified(HostUpdateSummary {
                builds: Builds {
                    installed: 7,
                    candidate: number,
                },
                digest: "a".repeat(64),
                offer: Offered::Dev,
                provenance: CheckedProvenance::fixture(crate::build::Track::Dev),
            }),
            || {
                readable.then(|| {
                    interruptions(
                        "install.",
                        [
                            ("install.bridge", true),
                            ("install.work.proxy", true),
                            ("install.work.runtime", true),
                        ],
                    )
                    .unwrap()
                })
            },
        )
    }

    #[test]
    fn only_a_matching_checked_build_with_known_impact_is_offered() {
        let selected = Selection {
            track: SelectedTrack::Dev,
            generation: 1,
        };
        assert_eq!(
            prepared(selected, 8, true).err(),
            Some(Refusal::PublicationInvalid)
        );
        assert_eq!(
            prepared(selected, 9, false).err(),
            Some(Refusal::ImpactUnavailable)
        );
        assert!(matches!(
            finish(
                selected,
                9,
                "dev-9".into(),
                HostUpdatePreview::CandidateRefused(HostUpdateCandidateRefusal::NotNewer),
                || panic!()
            ),
            Ok(Outcome::Current { installed: 9, .. })
        ));
        assert_eq!(
            finish(
                selected,
                7,
                "dev-9".into(),
                HostUpdatePreview::CandidateRefused(HostUpdateCandidateRefusal::Provenance),
                || panic!()
            )
            .err(),
            Some(Refusal::BuildRefused)
        );
    }

    #[cfg(feature = "test-simulated-host")]
    #[test]
    fn signed_dev_publication_reaches_device_through_stored_selection() {
        use crate::update::publication::{Answer, ListingError};

        const DIGEST: &str = "6612aaa38c8211eea884c4b6f40296ce73600597b24a7fbbe81485b87809b721";
        const API: &str = "https://api.github.com/repos/victorbonnet/enclos";
        const LIST: &str = r#"[
            {"tag_name":"dev-497","draft":false,"prerelease":true,"published_at":"2026-01-01T00:00:00Z"},
            {"tag_name":"dev-498","draft":false,"prerelease":true,"published_at":"2026-01-02T00:00:00Z"}
        ]"#;
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/marked-linux-dev-498");
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let device = store.device(&phone.id).unwrap().unwrap();
        let hub = &bridge.hub;
        let layout = &hub.layout;
        std::fs::create_dir_all(layout.data()).unwrap();
        std::fs::set_permissions(layout.data(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(layout.config_file(), "enclos_releases=true").unwrap();
        *hub.host_update_platform.lock().unwrap() = Some(true);
        let selected = selection::compare_and_set(
            layout,
            selection::read(layout).unwrap(),
            SelectedTrack::Dev,
        )
        .unwrap();
        let of = MessageId::new("signed").unwrap();
        let interrupts = Interrupts {
            bridge: true,
            sandboxes: vec![],
        };

        // Simulate only the x86_64 Linux host mark/target, HTTP replies and
        // service impact. The paired store, selection snapshot and rechecks,
        // discovery, ProductionVerifier (including signature and archive),
        // device reply and in-memory token are real.
        use Source::*;
        #[derive(Clone, Copy)]
        enum Source {
            Signed,
            Offline,
            Malformed,
            BadBundle,
            BadSignature,
            BadArchive,
            WrongTarget,
            Changed,
        }
        let download = |track, source| {
            let mut requests = 0;
            assert_eq!(track, SelectedTrack::Dev);
            offer::fetch_fixture(track, |ask, _| {
                requests += 1;
                let body = match requests {
                    1 => {
                        assert_eq!(ask.url, format!("{API}/releases?per_page=100&page=1"));
                        match source {
                            Offline => return Err(ListingError::TimedOut),
                            Malformed => b"[{}]".to_vec(),
                            _ => LIST.as_bytes().to_vec(),
                        }
                    }
                    2 => {
                        let name = "enclos-x86_64-unknown-linux-musl.tar.gz";
                        assert_eq!(
                            ask.url,
                            format!(
                                "https://github.com/victorbonnet/enclos/releases/download/dev-498/{name}"
                            )
                        );
                        let mut bytes = std::fs::read(fixtures.join(name)).unwrap();
                        match source {
                            BadArchive => bytes[0] = 0,
                            WrongTarget => {
                                let at = bytes.windows(6).position(|w| w == b"x86_64").unwrap();
                                bytes[at] = b'y';
                            }
                            _ => {}
                        }
                        bytes
                    }
                    3 => {
                        if !matches!(source, BadArchive | WrongTarget) {
                            assert_eq!(ask.url, format!("{API}/attestations/sha256:{DIGEST}"));
                        }
                        let mut bundle =
                            std::fs::read_to_string(fixtures.join("attestation.jsonl")).unwrap();
                        if matches!(source, BadBundle) {
                            bundle = "{}".to_owned();
                        } else if matches!(source, BadSignature) {
                            // Change one base64 character inside the signature scalar.
                            // The JSON, signed payload and archive remain intact.
                            let prefix = r#""sig":"MEQCIB"#;
                            let i = bundle.find(prefix).unwrap() + prefix.len();
                            assert_eq!(&bundle[i..=i], "G");
                            bundle.replace_range(i..=i, "H");
                        }
                        format!(r#"{{"attestations":[{{"bundle":{bundle}}}]}}"#).into_bytes()
                    }
                    _ => panic!("unexpected HTTP request"),
                };
                Ok(Answer::new(body))
            })
        };
        let ask_as = |shape, installed, source| {
            let caller = (&store, &device, PERSON);
            hub.preview_as(caller, of.clone(), Os::Linux, shape, |layout| {
                refresh_with(
                    layout,
                    Host::Fixture(installed),
                    |track| download(track, source),
                    || {
                        assert_eq!(installed, 497);
                        if matches!(source, Changed) {
                            let release = selection::compare_and_set(
                                layout,
                                selected,
                                SelectedTrack::Release,
                            )
                            .unwrap();
                            selection::compare_and_set(layout, release, SelectedTrack::Dev)
                                .unwrap();
                        }
                        Some(interrupts.clone())
                    },
                )
                .map(|(outcome, _)| outcome)
            })
        };
        let ask = |installed, source| ask_as(Shape::V1, installed, source);

        // The same signed bytes, with the facts their signature established.
        let ToDevice::HostUpdateVerifiedPreviewed(verified) =
            ask_as(Shape::Verified, 497, Signed).into_wire()
        else {
            panic!("expected a verified preview");
        };
        assert_eq!(verified.of, of);
        assert_eq!(
            (verified.target, verified.track),
            (Target::Followed, Track::Dev)
        );
        assert_eq!(verified.tag, "dev-498");
        assert_eq!((verified.installed, verified.offered), (497, 498));
        assert_eq!(verified.archive, signed_archive());
        assert_eq!(
            verified.confirm.unwrap().preview,
            hub.host_preview.lock().unwrap().as_ref().unwrap().token
        );

        let before = Instant::now();
        let response = ask(497, Signed);
        let after = Instant::now();
        let PreviewVerification::ArchiveDigestAndSignedProvenanceChecked { digest, provenance } =
            &response.verification
        else {
            panic!("missing signed archive facts")
        };
        assert_eq!(digest, DIGEST);
        assert_eq!(
            provenance.commit,
            "ed08350c91d916e9ebc18cb789b76c59b6cff756"
        );
        assert_eq!(provenance.workflow, crate::build::Track::Dev);
        assert_eq!(provenance.target, "x86_64-unknown-linux-musl");
        let reply = response.reply;
        let wire = serde_json::to_string(&reply).unwrap();
        let ToDevice::HostUpdatePreviewed(reply) = reply else {
            panic!("expected signed preview, got {reply:?}");
        };
        assert_eq!(reply.of, of);
        assert_eq!(reply.track, Track::Dev);
        assert_eq!((reply.installed, reply.offered), (497, 498));
        assert_eq!(reply.tag, "dev-498");
        assert_eq!(reply.interrupts, interrupts);
        assert_eq!(reply.expires_in, 300);
        assert_eq!(
            wire,
            format!(
                r#"{{"type":"host.update.previewed","of":"signed","preview":{},"expires_in":300,"track":"dev","tag":"dev-498","installed":497,"offered":498,"interrupts":{{"bridge":true,"sandboxes":[]}}}}"#,
                serde_json::to_string(&reply.preview).unwrap()
            )
        );
        {
            let slot = hub.host_preview.lock().unwrap();
            let held = slot.as_ref().unwrap();
            assert_eq!(held.token, reply.preview);
            assert_eq!(held.binding.selection, selected);
            assert_eq!(held.binding.digest, DIGEST);
            assert_eq!(&held.binding.provenance, provenance);
            assert!((before + TTL..=after + TTL).contains(&held.expires));
        }
        // Confirm the real token with a second signed discovery. Only the
        // final handoff is inert. It must get exactly the verified bytes.
        hub.confirm_with(
            (&store, &device, PERSON),
            &of,
            &reply.preview,
            |layout| {
                refresh_with(
                    layout,
                    Host::Fixture(497),
                    |track| download(track, Signed),
                    || Some(interrupts.clone()),
                )
            },
            |_, binding, candidate| {
                assert_eq!(binding.digest, DIGEST);
                assert_eq!(crate::policy::sha256_hex(&candidate.archive), DIGEST);
                assert!(!candidate.provenance.is_empty());
                Ok(())
            },
        )
        .unwrap();
        let current = ask(498, Signed);
        assert_eq!(current.verification, PreviewVerification::Unavailable);
        assert_eq!(
            current.into_wire(),
            ToDevice::HostUpdateUpToDate(UpToDate {
                of: of.clone(),
                track: Track::Dev,
                installed: 498,
                newest: "dev-498".into(),
            })
        );
        assert!(hub.host_preview.lock().unwrap().is_none());
        for (source, reason) in [
            (Offline, Refusal::SourceUnavailable),
            (Malformed, Refusal::PublicationInvalid),
            (BadBundle, Refusal::BuildRefused),
            (BadSignature, Refusal::BuildRefused),
            (BadArchive, Refusal::BuildRefused),
            (WrongTarget, Refusal::BuildRefused),
        ] {
            for shape in [Shape::V1, Shape::Verified] {
                let response = ask_as(shape, 497, source);
                assert_eq!(response.verification, PreviewVerification::Unavailable);
                assert_eq!(
                    response.into_wire(),
                    ToDevice::HostUpdatePreviewRefused {
                        of: of.clone(),
                        reason,
                    }
                );
                assert!(hub.host_preview.lock().unwrap().is_none());
            }
        }
        // Once, as the change expects the selection as it was stored.
        let response = ask(497, Changed);
        assert_eq!(response.verification, PreviewVerification::Unavailable);
        assert_eq!(
            response.into_wire(),
            ToDevice::HostUpdatePreviewRefused {
                of,
                reason: Refusal::SelectionChanged,
            }
        );
        assert!(hub.host_preview.lock().unwrap().is_none());
    }

    /// What the signature over the fixture build `dev-498` establishes.
    #[cfg(feature = "test-simulated-host")]
    fn signed_archive() -> VerifiedArchive {
        VerifiedArchive {
            sha256: "6612aaa38c8211eea884c4b6f40296ce73600597b24a7fbbe81485b87809b721".into(),
            commit: "ed08350c91d916e9ebc18cb789b76c59b6cff756".into(),
            workflow: Track::Dev,
            platform: Platform::LinuxX86_64,
        }
    }

    #[cfg(feature = "test-simulated-host")]
    #[test]
    fn signed_named_track_preview_checks_provenance_and_clears_unavailable_outcomes() {
        use crate::update::publication::{Answer, ListingError};

        const DIGEST: &str = "6612aaa38c8211eea884c4b6f40296ce73600597b24a7fbbe81485b87809b721";
        const ARCHIVE: &str = "enclos-x86_64-unknown-linux-musl.tar.gz";
        let published = |tag: &str, prerelease: bool| {
            format!(
                r#"{{"tag_name":"{tag}","draft":false,"prerelease":{prerelease},"published_at":"2026-01-02T00:00:00Z"}}"#
            )
        };
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/marked-linux-dev-498");
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let device = store.device(&phone.id).unwrap().unwrap();
        let hub = &bridge.hub;
        let layout = &hub.layout;
        std::fs::create_dir_all(layout.data()).unwrap();
        std::fs::set_permissions(layout.data(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(layout.config_file(), "").unwrap();
        *hub.host_update_platform.lock().unwrap() = Some(true);
        let of = MessageId::new("signed-track").unwrap();
        let interrupts = Interrupts {
            bridge: true,
            sandboxes: vec![],
        };

        use Source::*;
        #[derive(Clone, Copy)]
        enum Source {
            Signed,
            Offline,
            Malformed,
            OlderUnderNewerTag,
            BadSignature,
        }
        let download = |track: SelectedTrack, source: Source| {
            let mut requests = 0;
            offer::fetch_fixture(track, |ask, _| {
                requests += 1;
                let body = match requests {
                    1 => {
                        let latest = ask.url.ends_with("/releases/latest");
                        assert_eq!(latest, track == SelectedTrack::Release);
                        match (track, source) {
                            (_, Offline) => return Err(ListingError::TimedOut),
                            (_, Malformed) => b"[{}]".to_vec(),
                            (SelectedTrack::Release, _) => published("v0.9.0", false).into_bytes(),
                            (SelectedTrack::Dev, OlderUnderNewerTag) => {
                                format!("[{}]", published("dev-499", true)).into_bytes()
                            }
                            (SelectedTrack::Dev, _) => {
                                format!("[{}]", published("dev-498", true)).into_bytes()
                            }
                        }
                    }
                    2 => std::fs::read(fixtures.join(ARCHIVE)).unwrap(),
                    3 => {
                        assert!(ask.url.ends_with(DIGEST));
                        let mut bundle =
                            std::fs::read_to_string(fixtures.join("attestation.jsonl")).unwrap();
                        if matches!(source, BadSignature) {
                            let prefix = r#""sig":"MEQCIB"#;
                            let i = bundle.find(prefix).unwrap() + prefix.len();
                            assert_eq!(&bundle[i..=i], "G");
                            bundle.replace_range(i..=i, "H");
                        }
                        format!(r#"{{"attestations":[{{"bundle":{bundle}}}]}}"#).into_bytes()
                    }
                    _ => panic!("unexpected HTTP request"),
                };
                Ok(Answer::new(body))
            })
        };
        let ask_as = |shape, track, installed, source| {
            hub.track_preview_as(
                (&store, &device, PERSON),
                of.clone(),
                Os::Linux,
                track,
                shape,
                |layout, asked| {
                    inspect_track_with(
                        layout,
                        Host::Fixture(installed),
                        asked,
                        |track| download(track, source),
                        || Some(interrupts.clone()),
                    )
                },
            )
        };

        let ask = |track, installed, source| ask_as(Shape::V1, track, installed, source);

        assert_eq!(
            ask_as(Shape::Verified, Track::Dev, 497, Signed).into_wire(),
            ToDevice::HostUpdateVerifiedPreviewed(VerifiedPreviewed {
                of: of.clone(),
                target: Target::Dev,
                track: Track::Dev,
                tag: "dev-498".into(),
                installed: 497,
                offered: 498,
                interrupts: interrupts.clone(),
                archive: signed_archive(),
                confirm: None,
            })
        );
        assert!(hub.host_preview.lock().unwrap().is_none());

        // Host follows Release (no stored selection) while device asks for Dev.
        let response = ask(Track::Dev, 497, Signed);
        let PreviewVerification::ArchiveDigestAndSignedProvenanceChecked { digest, provenance } =
            &response.verification
        else {
            panic!("missing signed archive facts")
        };
        assert_eq!(digest, DIGEST);
        assert_eq!(
            provenance.commit,
            "ed08350c91d916e9ebc18cb789b76c59b6cff756"
        );
        assert_eq!(provenance.workflow, crate::build::Track::Dev);
        assert_eq!(provenance.target, "x86_64-unknown-linux-musl");
        let reply = response.into_wire();
        assert_eq!(
            serde_json::to_string(&reply).unwrap(),
            r#"{"type":"host.update.track_previewed","of":"signed-track","track":"dev","tag":"dev-498","installed":497,"offered":498,"interrupts":{"bridge":true,"sandboxes":[]}}"#
        );
        assert!(hub.host_preview.lock().unwrap().is_none());
        assert!(!layout.host_update_selection().exists());

        let current = ask(Track::Dev, 498, Signed);
        assert_eq!(current.verification, PreviewVerification::Unavailable);
        assert_eq!(
            current.into_wire(),
            ToDevice::HostUpdateUpToDate(UpToDate {
                of: of.clone(),
                track: Track::Dev,
                installed: 498,
                newest: "dev-498".into(),
            })
        );
        assert!(hub.host_preview.lock().unwrap().is_none());

        for (track, source, reason) in [
            (Track::Release, Signed, Refusal::BuildRefused),
            (Track::Dev, BadSignature, Refusal::BuildRefused),
            (Track::Dev, OlderUnderNewerTag, Refusal::PublicationInvalid),
            (Track::Dev, Malformed, Refusal::PublicationInvalid),
            (Track::Dev, Offline, Refusal::SourceUnavailable),
        ] {
            for shape in [Shape::V1, Shape::Verified] {
                let response = ask_as(shape, track, 497, source);
                assert_eq!(response.verification, PreviewVerification::Unavailable);
                assert_eq!(
                    response.into_wire(),
                    ToDevice::HostUpdatePreviewRefused {
                        of: of.clone(),
                        reason,
                    }
                );
                assert!(hub.host_preview.lock().unwrap().is_none());
            }
        }
        assert!(!layout.host_update_selection().exists());
    }

    #[test]
    fn disconnected_update_is_reported_by_a_new_bridge_process() {
        use super::super::connection_end_tests::connect_with;
        use crate::update::host::Outcome as End;
        const ROOT: &str = "ENCLOS_TEST_HOST_RECEIPT";
        let op = MessageId::new("one").unwrap();
        if let Some(root) = std::env::var_os(ROOT) {
            let restarted = bridge(std::path::Path::new(&root));
            let store = Store::open(&restarted.store).unwrap();
            let device = store.devices().unwrap().pop().unwrap();
            assert!(restarted.hub.host_preview.lock().unwrap().is_none());
            assert_eq!(
                restarted
                    .hub
                    .host_operation(&store, &device, PERSON, op.clone(), op.clone(), None),
                ToDevice::HostUpdateState {
                    of: op.clone(),
                    operation: op,
                    state: State::Restored
                }
            );
            return;
        }
        let folder = tempfile::tempdir().unwrap();
        let first = bridge(folder.path());
        let phone = paired(&first, "n-pixel");
        let store = Store::open(&first.store).unwrap();
        store.set_host(PERSON).unwrap();
        let device = store.device(&phone.id).unwrap().unwrap();
        let (link, _) = connect_with(&first, &phone, PERSON, vec![]);
        let layout = &first.hub.layout;
        std::fs::create_dir_all(layout.data()).unwrap();
        std::fs::set_permissions(layout.data(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(layout.config_file(), "").unwrap();
        let selected = selection::compare_and_set(
            layout,
            selection::read(layout).unwrap(),
            SelectedTrack::Dev,
        )
        .unwrap();
        let ToDevice::HostUpdatePreviewed(reply) =
            first
                .hub
                .preview_with(&store, &device, PERSON, op.clone(), Os::Linux, |_| {
                    prepared(selected, 9, true)
                })
        else {
            panic!()
        };
        first
            .hub
            .confirm_with(
                (&store, &device, PERSON),
                &op,
                &reply.preview,
                |_| Ok((prepared(selected, 9, true)?, ())),
                |receipt, binding, ()| {
                    receipt.stage_and_launch(
                        &device,
                        &op,
                        binding,
                        b"archive",
                        b"bundle",
                        || Ok(()),
                    )?;
                    Ok(())
                },
            )
            .unwrap();
        let receipt = Receipt::for_device(layout, &device, &op);
        receipt
            .execute(layout, &first.store, |_, asked, _| {
                drop(link);
                assert_eq!(receipt.state(), State::Unknown);
                let crate::update::host::Asked::Update(request) = asked else {
                    panic!()
                };
                assert_eq!(std::fs::read(&request.archive).unwrap(), b"archive");
                assert!(
                    selection::compare_and_set(layout, selected, SelectedTrack::Release).is_err()
                );
                End::Restored {
                    failure: "synthetic".into(),
                    notes: vec![],
                }
            })
            .unwrap();
        assert!(
            receipt
                .execute(layout, &first.store, |_, _, _| panic!("replay"))
                .is_err()
        );
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!(
                    "{}::disconnected_update_is_reported_by_a_new_bridge_process",
                    module_path!().split_once("::").unwrap().1
                ),
            ])
            .env(ROOT, folder.path())
            .output()
            .unwrap();
        assert!(
            child.status.success() && String::from_utf8_lossy(&child.stdout).contains("1 passed"),
            "{child:?}"
        );
        let restarted = bridge(folder.path());
        let (mut link, _) = connect_with(&restarted, &phone, PERSON, vec![]);
        link.send_raw(br#"{"v":1,"id":"s","type":"host.update.status","operation":"one"}"#);
        assert!(matches!(
            link.receive(),
            Some(ToDevice::HostUpdateState {
                state: State::Restored,
                ..
            })
        ));
    }

    #[test]
    fn only_a_fresh_matching_confirmation_launches_once() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let device = store.device(&phone.id).unwrap().unwrap();
        let hub = &bridge.hub;
        let layout = &hub.layout;
        std::fs::create_dir_all(layout.data()).unwrap();
        std::fs::set_permissions(layout.data(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let selected = selection::compare_and_set(
            layout,
            selection::read(layout).unwrap(),
            SelectedTrack::Dev,
        )
        .unwrap();
        let launches = std::cell::Cell::new(0);
        for case in ["expired", "digest", "impact", "authority", "ok", "reuse"] {
            let op = MessageId::new("one").unwrap();
            let ToDevice::HostUpdatePreviewed(reply) =
                hub.preview_with(&store, &device, PERSON, op.clone(), Os::Linux, |_| {
                    prepared(selected, 9, true)
                })
            else {
                panic!()
            };
            if case == "expired" {
                hub.host_preview.lock().unwrap().as_mut().unwrap().expires = Instant::now();
            }
            let confirm = || {
                hub.confirm_with(
                    (&store, &device, PERSON),
                    &op,
                    &reply.preview,
                    |_| {
                        let Outcome::Offer(mut binding) = prepared(selected, 9, true)? else {
                            panic!()
                        };
                        match case {
                            "digest" => binding.digest.push('b'),
                            "impact" => binding.interrupts.bridge = false,
                            "authority" => store.set_host("other@example.org").unwrap(),
                            _ => {}
                        }
                        Ok((Outcome::Offer(binding), ()))
                    },
                    |receipt, _, ()| {
                        assert!(receipt.claim().is_err());
                        launches.set(launches.get() + 1);
                        Ok(())
                    },
                )
            };
            assert_eq!(confirm().is_ok(), case == "ok", "{case}");
            store.set_host(PERSON).unwrap();
            assert!(confirm().is_err(), "{case}");
        }
        assert_eq!(launches.get(), 1);
    }

    /// The candidate check and the interruption reading are given here. The
    /// paired device, the stored selection and the reply are real.
    #[test]
    fn a_preview_names_the_hosts_selected_track_and_changes_no_file() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let device = store.device(&phone.id).unwrap().unwrap();
        let hub = &bridge.hub;
        let layout = &hub.layout;
        std::fs::create_dir_all(layout.data()).unwrap();
        std::fs::set_permissions(layout.data(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let files = || {
            std::fs::read_dir(layout.data())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .map(|path| (path.clone(), std::fs::read(path).ok()))
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let of = MessageId::new("req").unwrap();
        let interrupts = Interrupts {
            bridge: true,
            sandboxes: vec![],
        };
        for (selected, track, offer, tag) in [
            // No stored record: the host follows Release.
            (
                SelectedTrack::Release,
                Track::Release,
                Offered::Release("v0.9.0".into()),
                "v0.9.0",
            ),
            (SelectedTrack::Dev, Track::Dev, Offered::Dev, "dev-9"),
        ] {
            let mut selection = selection::read(layout).unwrap();
            if selection.track != selected {
                selection = selection::compare_and_set(layout, selection, selected).unwrap();
            }
            let before = files();
            let ask = |checked, installed| {
                hub.preview_with(&store, &device, PERSON, of.clone(), Os::Linux, |_| {
                    finish(selection, installed, tag.into(), checked, || {
                        Some(interrupts.clone())
                    })
                })
            };
            let reply = ask(
                HostUpdatePreview::CandidateVerified(HostUpdateSummary {
                    provenance: CheckedProvenance::fixture(offer.track()),
                    offer,
                    builds: Builds {
                        installed: 7,
                        candidate: 9,
                    },
                    digest: "a".repeat(64),
                }),
                7,
            );
            let ToDevice::HostUpdatePreviewed(reply) = reply else {
                panic!("expected a {track:?} preview, got {reply:?}");
            };
            assert_eq!(reply.track, track);
            assert_eq!(reply.tag, tag);
            assert_eq!((reply.installed, reply.offered), (7, 9));
            assert_eq!(reply.interrupts, interrupts);
            assert_eq!(
                ask(
                    HostUpdatePreview::CandidateRefused(HostUpdateCandidateRefusal::NotNewer,),
                    9,
                ),
                ToDevice::HostUpdateUpToDate(UpToDate {
                    of: of.clone(),
                    track,
                    installed: 9,
                    newest: tag.into(),
                }),
            );
            assert_eq!(files(), before);
        }

        // A selection that became unreadable is neither guessed nor repaired.
        let selected = selection::read(layout).unwrap();
        let reply = hub.preview_with(&store, &device, PERSON, of.clone(), Os::Linux, |_| {
            std::fs::write(layout.host_update_selection(), b"{}").unwrap();
            prepared(selected, 9, true)
        });
        assert_eq!(
            reply,
            ToDevice::HostUpdatePreviewRefused {
                of,
                reason: Refusal::SelectionUnavailable,
            }
        );
        assert!(hub.host_preview.lock().unwrap().is_none());
        assert_eq!(
            std::fs::read(layout.host_update_selection()).unwrap(),
            b"{}"
        );
    }

    #[test]
    fn authorized_preview_is_ephemeral_exact_and_single_use() {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let mut device = store.device(&phone.id).unwrap().unwrap();
        let hub = &bridge.hub;
        let layout = &hub.layout;
        std::fs::create_dir_all(layout.data()).unwrap();
        std::fs::set_permissions(layout.data(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let selected = selection::compare_and_set(
            layout,
            selection::read(layout).unwrap(),
            SelectedTrack::Dev,
        )
        .unwrap();
        let before = std::fs::read(layout.host_update_selection()).unwrap();
        let files = || std::fs::read_dir(layout.data()).unwrap().count();
        let count = files();
        let of = MessageId::new("req").unwrap();
        let ask = |device: &Device| {
            hub.preview_with(&store, device, PERSON, of.clone(), Os::Linux, |_| {
                prepared(selected, 9, true)
            })
        };
        for case in 0..10 {
            let Ok(Outcome::Offer(mut current)) = prepared(selected, 9, true) else {
                panic!()
            };
            let ToDevice::HostUpdatePreviewed(reply) = ask(&device) else {
                panic!()
            };
            assert_eq!(reply.offered, 9);
            assert_eq!(reply.expires_in, 300);
            let mut slot = hub.host_preview.lock().unwrap();
            let expiry = slot.as_ref().unwrap().expires;
            let now = if case == 1 { expiry } else { expiry - TTL };
            device.id.push('x');
            assert!(!Held::consume(
                &mut slot,
                &device,
                &reply.preview,
                &current,
                now - Duration::from_millis(1)
            ));
            device.id.pop();
            match case {
                2 => current.selection.generation += 1,
                3 => current.digest = "b".repeat(64),
                4 => current.provenance.commit = "b".repeat(40),
                5 => current.provenance.workflow = crate::build::Track::Release,
                6 => current.provenance.target = "aarch64-unknown-linux-musl".into(),
                7 => current.installed += 1,
                8 => current.tag = "dev-10".into(),
                9 => current.selection.track = SelectedTrack::Release,
                _ => {}
            }
            assert_eq!(
                Held::consume(&mut slot, &device, &reply.preview, &current, now),
                case == 0
            );
            assert!(!Held::consume(
                &mut slot,
                &device,
                &reply.preview,
                &current,
                now
            ));
        }
        assert_eq!(
            hub.preview_with(&store, &device, PERSON, of.clone(), Os::Linux, |_| {
                Ok(Outcome::Current {
                    selection: selected,
                    installed: 9,
                    tag: "dev-9".into(),
                })
            }),
            ToDevice::HostUpdateUpToDate(UpToDate {
                of: of.clone(),
                track: Track::Dev,
                installed: 9,
                newest: "dev-9".into()
            })
        );
        assert!(hub.host_preview.lock().unwrap().is_none());
        assert_eq!(files(), count);
        let root = crate::service::writer_lock::candidate_dir(layout.data());
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let journal = root.join("host-update.json");
        std::fs::write(&journal, b"unreadable transaction").unwrap();
        assert_eq!(
            ask(&device),
            ToDevice::HostUpdatePreviewRefused {
                of: of.clone(),
                reason: Refusal::HostNotReady,
            }
        );
        assert!(hub.host_preview.lock().unwrap().is_none());
        assert_eq!(std::fs::read(&journal).unwrap(), b"unreadable transaction");
        std::fs::remove_file(journal).unwrap();
        assert_eq!(
            std::fs::read(layout.host_update_selection()).unwrap(),
            before
        );
        let refused = |reason| ToDevice::HostUpdatePreviewRefused {
            of: of.clone(),
            reason,
        };
        assert_eq!(
            hub.preview_with(&store, &device, PERSON, of.clone(), Os::MacOs, |_| panic!()),
            refused(Refusal::Unsupported)
        );
        assert_eq!(
            hub.preview_with(&store, &device, PERSON, of.clone(), Os::Linux, |_| {
                let release =
                    selection::compare_and_set(layout, selected, SelectedTrack::Release).unwrap();
                selection::compare_and_set(layout, release, SelectedTrack::Dev).unwrap();
                prepared(selected, 9, true)
            }),
            refused(Refusal::SelectionChanged)
        );
        assert_eq!(
            hub.preview_with(&store, &device, PERSON, of.clone(), Os::Linux, |_| {
                store.set_host("other@example.org").unwrap();
                prepared(selected, 9, true)
            }),
            refused(Refusal::NotAllowed)
        );
        assert!(hub.host_preview.lock().unwrap().is_none());
    }
}
