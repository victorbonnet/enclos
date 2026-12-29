//! Read-only host previews. No persistent receipts or update commands.
use super::*;
use crate::bridge::host_updates::{
    self, HostUpdateAuthority, HostUpdateCandidateRefusal, HostUpdatePreview, HostUpdateRefusal,
    SelectedTrackRefusal, SelectedTrackSnapshot,
};
use crate::layout::{Layout, Os};
use crate::update::{
    coordinator::SelectedTrack,
    offer,
    selection::{self, Selection},
};
use enclos_protocol::device::host_update_v1::{
    Interrupts, Preview, Previewed, Refusal, Track, UpToDate,
};
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(300);

#[derive(PartialEq, Eq)]
struct Binding {
    selection: Selection,
    tag: String,
    installed: u32,
    offered: u32,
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
    // No protocol operation consumes a preview yet. A caller must first
    // reauthorize and independently refresh the full binding.
    #[allow(dead_code)]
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
        if held.device != device.id
            || held.person != device.person
            || held.noise_key != device.noise_key
            || held.device_key != device.device_key
            || &held.token != token
        {
            return false;
        }
        slot.take().is_some_and(|held| &held.binding == current)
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
    produce_with(layout, Host::Running, offer::download, || impact(layout))
}

enum Host {
    Running,
    #[cfg(all(test, target_os = "linux", feature = "test-simulated-host"))]
    Fixture(u32),
}

fn produce_with(
    layout: &Layout,
    host: Host,
    download: impl FnOnce(SelectedTrack) -> Result<offer::Download, offer::Failure>,
    impact: impl FnOnce() -> Option<Interrupts>,
) -> Result<Outcome, Refusal> {
    let installed = match host {
        Host::Running => {
            crate::build::Build::this()
                .ok_or(Refusal::UnmarkedBuild)?
                .number
        }
        #[cfg(all(test, target_os = "linux", feature = "test-simulated-host"))]
        Host::Fixture(number) => number,
    };
    let snapshot =
        SelectedTrackSnapshot::read(layout).map_err(|_| Refusal::SelectionUnavailable)?;
    let selection = snapshot.selection();
    if lookup_enabled(layout) != Some(true) {
        return Err(Refusal::HostNotReady);
    }
    let download = download(selection.track).map_err(|e| match e {
        offer::Failure::Offline => Refusal::SourceUnavailable,
        offer::Failure::Invalid => Refusal::PublicationInvalid,
        offer::Failure::Empty => Refusal::NothingPublished,
        offer::Failure::Unsupported => Refusal::Unsupported,
    })?;
    let tag = download.tag;
    // NotNewer follows authentication but does not carry the checked number.
    // Require the very same canonical Dev filename even on that path.
    if selection.track == SelectedTrack::Dev {
        let prefix = format!("enclos-v1-{tag}-");
        if !download
            .candidate
            .archive
            .get(10..)
            .is_some_and(|name| name.starts_with(prefix.as_bytes()))
        {
            return Err(Refusal::PublicationInvalid);
        }
    }
    let checked = match host {
        Host::Running => snapshot.check(download.candidate, download.offer),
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
    finish(selection, installed, tag, checked.preview, impact)
}

fn finish(
    selection: Selection,
    installed: u32,
    tag: String,
    checked: HostUpdatePreview,
    impact: impl FnOnce() -> Option<Interrupts>,
) -> Result<Outcome, Refusal> {
    match checked {
        HostUpdatePreview::CandidateRefused(HostUpdateCandidateRefusal::NotNewer) => {
            Ok(Outcome::Current {
                selection,
                installed,
                tag,
            })
        }
        HostUpdatePreview::CandidateRefused(_) => Err(Refusal::BuildRefused),
        HostUpdatePreview::CandidateVerified(summary) => {
            let offered = summary.builds.candidate;
            if summary.builds.installed != installed
                || !summary.builds.newer()
                || (selection.track == SelectedTrack::Dev && tag != format!("dev-{offered}"))
            {
                return Err(Refusal::PublicationInvalid);
            }
            Ok(Outcome::Offer(Binding {
                selection,
                installed,
                offered,
                tag,
                digest: summary.digest,
                interrupts: impact().ok_or(Refusal::ImpactUnavailable)?,
            }))
        }
    }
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

#[cfg(target_os = "linux")]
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

impl Hub {
    pub(super) fn host_update_preview(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        of: MessageId,
    ) -> ToDevice {
        self.preview_with(store, device, person, of, Os::current(), produce)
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
        let authorize = || {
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
        };
        let answer = || {
            authorize()?;
            let mut slot = self.host_preview.try_lock().map_err(|_| Refusal::Busy)?;
            *slot = None;
            let result = prepare(&self.layout);
            authorize()?;
            let outcome = result?;
            let selected = match &outcome {
                Outcome::Offer(b) => b.selection,
                Outcome::Current { selection, .. } => *selection,
            };
            if selection::read(&self.layout).map_err(|_| Refusal::SelectionUnavailable)? != selected
            {
                return Err(Refusal::SelectionChanged);
            }
            let track = match selected.track {
                SelectedTrack::Release => Track::Release,
                SelectedTrack::Dev => Track::Dev,
            };
            match outcome {
                Outcome::Current { installed, tag, .. } => {
                    Ok(ToDevice::HostUpdateUpToDate(UpToDate {
                        of: of.clone(),
                        installed,
                        track,
                        newest: tag,
                    }))
                }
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
                    let reply = ToDevice::HostUpdatePreviewed(reply);
                    if !fits_device(&reply) {
                        return Err(Refusal::ImpactUnavailable);
                    }
                    *slot = Some(Held {
                        device: device.id.clone(),
                        person: device.person.clone(),
                        noise_key: device.noise_key.clone(),
                        device_key: device.device_key.clone(),
                        token,
                        expires: Instant::now() + TTL,
                        binding,
                    });
                    Ok(reply)
                }
            }
        };
        answer().unwrap_or_else(|reason| ToDevice::HostUpdatePreviewRefused { of, reason })
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::super::connection_end_tests::{PERSON, bridge, paired};
    use super::*;
    use crate::bridge::host_updates::HostUpdateSummary;
    use crate::update::coordinator::{Builds, Offered};
    use std::os::unix::fs::PermissionsExt;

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

    fn prepared(selection: Selection, number: u32, readable: bool) -> Result<Outcome, Refusal> {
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
            }),
            || {
                readable.then_some(Interrupts {
                    bridge: true,
                    sandboxes: vec![],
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
                        std::fs::read(fixtures.join(name)).unwrap()
                    }
                    3 => {
                        assert_eq!(ask.url, format!("{API}/attestations/sha256:{DIGEST}"));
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
        let ask = |installed, source| {
            hub.preview_with(&store, &device, PERSON, of.clone(), Os::Linux, |layout| {
                produce_with(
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
            })
        };

        let before = Instant::now();
        let reply = ask(497, Signed);
        let after = Instant::now();
        let ToDevice::HostUpdatePreviewed(reply) = reply else {
            panic!("expected signed preview, got {reply:?}");
        };
        assert_eq!(reply.of, of);
        assert_eq!(reply.track, Track::Dev);
        assert_eq!((reply.installed, reply.offered), (497, 498));
        assert_eq!(reply.tag, "dev-498");
        assert_eq!(reply.interrupts, interrupts);
        assert_eq!(reply.expires_in, 300);
        {
            let slot = hub.host_preview.lock().unwrap();
            let held = slot.as_ref().unwrap();
            assert_eq!(held.token, reply.preview);
            assert_eq!(held.binding.selection, selected);
            assert_eq!(held.binding.digest, DIGEST);
            assert!((before + TTL..=after + TTL).contains(&held.expires));
        }
        assert_eq!(
            ask(498, Signed),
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
            (Changed, Refusal::SelectionChanged),
        ] {
            assert_eq!(
                ask(497, source),
                ToDevice::HostUpdatePreviewRefused {
                    of: of.clone(),
                    reason,
                }
            );
            assert!(hub.host_preview.lock().unwrap().is_none());
        }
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
        let Ok(Outcome::Offer(mut current)) = prepared(selected, 9, true) else {
            panic!()
        };
        for case in 0..4 {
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
            if case == 2 {
                current.selection.generation += 1
            }
            if case == 3 {
                current.digest.push('b')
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
            current.selection = selected;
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
