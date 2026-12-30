//! A receipt belongs to one pairing and operation. It lives outside app.db
//! and the updater's temporary backups so rollback cannot undo a claim.
use super::{Binding, Interrupts, SelectedTrack, Selection, Store, Track};
use crate::model::audit::Actor;
use crate::update::{
    coordinator::{Builds, Offered},
    host::{Asked, Request},
    selection,
};
use std::path::Path;

use super::Device;
use crate::layout::Layout;
use crate::policy::sha256_hex;
use crate::update::host::Outcome;
use enclos_protocol::MessageId;
use enclos_protocol::device::host_update_v1::State;
use rustix::fs::{Mode, OFlags, openat};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::PathBuf;

pub(super) struct Receipt(PathBuf);

impl Receipt {
    pub(super) fn for_device(layout: &Layout, device: &Device, operation: &MessageId) -> Self {
        let identity = serde_json::to_vec(&(
            &device.id,
            &device.person,
            &device.noise_key,
            &device.device_key,
            operation,
        ))
        .expect("strings and bytes serialize");
        Self(
            layout
                .data()
                .join(format!("host-operation-{}", sha256_hex(&identity))),
        )
    }

    // mkdir is exclusive across bridge processes. The directory itself means
    // unknown until a complete result appears. Never reuse or remove it.
    pub(super) fn claim(&self) -> io::Result<()> {
        fs::DirBuilder::new().mode(0o700).create(&self.0)?;
        File::open(self.0.parent().unwrap())?.sync_all()
    }

    fn directory(&self) -> io::Result<File> {
        let dir = File::from(rustix::fs::open(
            &self.0,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )?);
        let meta = dir.metadata()?;
        if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(dir)
    }

    fn read(&self, name: &str, limit: u64) -> io::Result<Vec<u8>> {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let file = File::from(openat(self.directory()?, name, flags, Mode::empty())?);
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o077 != 0
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bytes = Vec::new();
        file.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(bytes)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let dir = self.directory()?;
        let flags =
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let mut file = File::from(openat(&dir, name, flags, Mode::RUSR | Mode::WUSR)?);
        file.write_all(bytes)?;
        file.sync_all()?;
        dir.sync_all()
    }

    pub(super) fn record(&self, end: &Outcome) -> io::Result<()> {
        let state = match end {
            Outcome::Updated { .. } => State::Updated,
            Outcome::Restored { .. } => State::Restored,
            Outcome::Refused { .. } | Outcome::Recovered { .. } => State::Failed,
            Outcome::RestoredUnconfirmed { .. }
            | Outcome::Unfinished { .. }
            | Outcome::AlreadyEnded { .. }
            | Outcome::NothingToRecover => State::Unknown,
        };
        self.write("result", &serde_json::to_vec(&state)?)
    }

    pub(super) fn state(&self) -> State {
        match self.read("result", 32).as_deref() {
            Ok(br#""updated""#) => State::Updated,
            Ok(br#""restored""#) => State::Restored,
            Ok(br#""failed""#) => State::Failed,
            _ => State::Unknown,
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Job {
    device: String,
    operation: MessageId,
    generation: u64,
    track: Track,
    tag: String,
    builds: Builds,
    digest: String,
    interrupts: Interrupts,
}

impl Receipt {
    fn clear_inputs(&self) {
        if let Ok(dir) = self.directory() {
            for name in ["archive", "provenance", "job"] {
                let _ = rustix::fs::unlinkat(&dir, name, rustix::fs::AtFlags::empty());
            }
        }
    }

    pub(super) fn stage_and_launch(
        &self,
        device: &Device,
        operation: &MessageId,
        binding: &Binding,
        archive: &[u8],
        provenance: &[u8],
        launch: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let job = Job {
            device: device.id.clone(),
            operation: operation.clone(),
            generation: binding.selection.generation,
            track: match binding.selection.track {
                SelectedTrack::Dev => Track::Dev,
                SelectedTrack::Release => Track::Release,
            },
            tag: binding.tag.clone(),
            builds: Builds {
                installed: binding.installed,
                candidate: binding.offered,
            },
            digest: binding.digest.clone(),
            interrupts: binding.interrupts.clone(),
        };
        let write_inputs = || {
            self.write("archive", archive)?;
            self.write("provenance", provenance)?;
            self.write("job", &serde_json::to_vec(&job)?)
        };
        if write_inputs().is_err() {
            self.clear_inputs();
            return self.record(&Outcome::Refused {
                why: "Could not stage the update.".into(),
            });
        }
        launch().inspect_err(|_| {
            // Race the worker for its exclusive start marker. Only the winner
            // owns the inputs. A delayed worker cannot start after cleanup.
            if self.write("started", b"").is_ok() {
                self.clear_inputs();
            }
        })
    }

    fn authorized(&self, layout: &Layout, db: &Path, job: &Job) -> Option<Device> {
        // No migrations and no handle held while the updater replaces app.db.
        let store = Store {
            db: rusqlite::Connection::open_with_flags(
                db,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .ok()?,
        };
        let (person, device) = store.host_device_authority(&job.device).ok()?;
        let device = device?;
        (person.as_ref() == Some(&device.person)
            && Self::for_device(layout, &device, &job.operation).0 == self.0)
            .then_some(device)
    }

    pub(super) fn execute(
        &self,
        layout: &Layout,
        db: &Path,
        run: impl FnOnce(&Actor, &Asked, &Job) -> Outcome,
    ) -> io::Result<Outcome> {
        // Also fence a repeated service invocation, before entering the updater.
        self.write("started", b"")?;
        let prepare = || -> Option<_> {
            let job: Job = serde_json::from_slice(&self.read("job", 128 * 1024).ok()?).ok()?;
            let (track, offer) = match job.track {
                Track::Dev => (SelectedTrack::Dev, Offered::Dev),
                Track::Release => (SelectedTrack::Release, Offered::Release(job.tag.clone())),
            };
            let guard = selection::hold(
                layout,
                Selection {
                    track,
                    generation: job.generation,
                },
            )
            .ok()?;
            let device = self.authorized(layout, db, &job)?;
            let actor = super::super::authority::device_actor(
                &device.person,
                &device.id,
                Some(job.operation.as_str()),
            );
            let asked = Asked::Update(Request {
                archive: self.0.join("archive"),
                provenance: self.0.join("provenance"),
                offer,
                selected: track,
            });
            Some((guard, actor, asked, job))
        };
        let outcome = match prepare() {
            Some((_guard, actor, asked, job)) => run(&actor, &asked, &job),
            None => Outcome::Refused {
                why: "The confirmed update is no longer available.".into(),
            },
        };
        let recorded = self.record(&outcome);
        self.clear_inputs();
        recorded?;
        Ok(outcome)
    }
}

pub(super) const LAUNCHER: &str = "/usr/bin/systemd-run";

fn service_command(layout: &Layout, key: &str) -> io::Result<std::process::Command> {
    let mut command = std::process::Command::new(LAUNCHER);
    // Keep this transient unit outside enclos.<install>.*. The updater
    // refuses loaded units there without corresponding installed files.
    command
        .args([
            "--user",
            "--collect",
            "--service-type=exec",
            "--property=Restart=no",
        ])
        .arg(format!(
            "--unit=enclos-host-update-{}",
            layout.install_id().map_err(io::Error::other)?
        ));
    for name in ["HOME", "ENCLOS_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME"] {
        let mut arg = std::ffi::OsString::from(format!("--setenv={name}="));
        arg.push(std::env::var_os(name).unwrap_or_default());
        command.arg(arg);
    }
    command.arg("--").arg(std::env::current_exe()?).args([
        "--yes",
        "update",
        "--paired-operation",
        key,
    ]);
    Ok(command)
}

impl Receipt {
    pub(super) fn launch(&self, layout: &Layout) -> io::Result<()> {
        let key = self
            .0
            .file_name()
            .and_then(|v| v.to_str())
            .and_then(|v| v.strip_prefix("host-operation-"))
            .ok_or(io::ErrorKind::InvalidInput)?;
        // Wait only for systemd to start the independent service. Losing
        // this acknowledgement says nothing about the update's outcome.
        if service_command(layout, key)?.status()?.success() {
            Ok(())
        } else {
            Err(io::Error::other("service launch unconfirmed"))
        }
    }
}

/// Internal entry for the independent user service. Never infer success
/// from the service exit code, the bridge returning, or a build number.
pub fn run_paired_update(layout: &Layout, key: &str) -> io::Result<Outcome> {
    if crate::layout::Os::current() != crate::layout::Os::Linux {
        return Err(io::ErrorKind::Unsupported.into());
    }
    if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let receipt = Receipt(layout.data().join(format!("host-operation-{key}")));
    let db = layout.app_store();
    let prefix = format!("enclos.{}.", layout.install_id().map_err(io::Error::other)?);
    receipt.execute(layout, &db, |actor, asked, job| {
        let check = receipt.before_install(layout, &db, job, &prefix);
        crate::update::host::run_guarded(layout, actor, asked, Some(&check))
    })
}

impl Receipt {
    fn before_install(
        &self,
        layout: &Layout,
        db: &Path,
        job: &Job,
        prefix: &str,
    ) -> impl Fn(&crate::update::coordinator::Verified, &[crate::service::ServiceLabel]) -> bool
    {
        move |verified, running| {
            verified.builds() == job.builds
                && verified.digest_hex() == job.digest
                && super::interruptions(prefix, running.iter().map(|label| (label.as_str(), true)))
                    .as_ref()
                    == Some(&job.interrupts)
                && super::lookup_enabled(layout) == Some(true)
                && self.authorized(layout, db, job).is_some()
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::super::super::connection_end_tests::{PERSON, bridge, paired};
    use super::super::{ErrorCode, Hub, Os, ToDevice};
    use super::*;

    #[test]
    fn lost_launch_ack_only_cleans_unclaimed_inputs() {
        confirmed("running");
        confirmed("orphan");
    }

    #[test]
    fn lost_authority_after_launch_requires_status() {
        confirmed("authority");
    }

    fn staged(test: impl FnOnce(&Layout, &Store, &Receipt, Selection)) {
        use std::os::unix::fs::PermissionsExt;
        let folder = tempfile::tempdir().unwrap();
        let layout = Layout::at(folder.path());
        fs::create_dir_all(layout.data()).unwrap();
        fs::set_permissions(layout.data(), fs::Permissions::from_mode(0o700)).unwrap();
        let store = Store::open(&layout.app_store()).unwrap();
        let device = Device {
            id: "phone".into(),
            person: "host@example.org".into(),
            name: "Phone".into(),
            noise_key: vec![1; 32],
            device_key: vec![2; 32],
            push_key: vec![3; 32],
            push_token: None,
            paired: 0,
            seen: None,
            node: Some("node".into()),
        };
        store.set_host(&device.person).unwrap();
        store.add_device(&device).unwrap();
        let selected = selection::compare_and_set(
            &layout,
            selection::read(&layout).unwrap(),
            SelectedTrack::Dev,
        )
        .unwrap();
        let op = MessageId::new("op-1").unwrap();
        let receipt = Receipt::for_device(&layout, &device, &op);
        receipt.claim().unwrap();
        let super::super::Outcome::Offer(binding) =
            super::super::tests::prepared(selected, 9, true).unwrap()
        else {
            panic!()
        };
        receipt
            .stage_and_launch(&device, &op, &binding, b"archive", b"bundle", || Ok(()))
            .unwrap();
        test(&layout, &store, &receipt, selected);
    }

    #[test]
    fn worker_refuses_revoked_pairing_or_changed_track() {
        for revoke in [true, false] {
            staged(|layout, store, receipt, selected| {
                let job: Job =
                    serde_json::from_slice(&receipt.read("job", 128 * 1024).unwrap()).unwrap();
                assert!(
                    receipt
                        .authorized(layout, &layout.app_store(), &job)
                        .is_some()
                );
                if revoke {
                    assert!(store.remove_device("phone").unwrap());
                } else {
                    selection::compare_and_set(layout, selected, SelectedTrack::Release).unwrap();
                }
                let end = receipt
                    .execute(layout, &layout.app_store(), |_, _, _| {
                        panic!("revoked job ran")
                    })
                    .unwrap();
                assert!(matches!(end, Outcome::Refused { .. }));
                assert_eq!(receipt.state(), State::Failed);
                assert!(!receipt.0.join("archive").exists());
                assert_eq!(job.interrupts.sandboxes.len(), 1);
                assert_eq!(job.interrupts.sandboxes[0].sandbox, "work");
                assert_eq!(job.interrupts.sandboxes[0].services, 2);
            });
        }
    }

    #[test]
    fn receipt_v1_compatibility_vector() {
        staged(|layout, _, receipt, _| {
            let path = layout.data().join(
                "host-operation-0694576148b5b8e1fbddefd0080c98b3afe8c98546cc571d4c1de97e8632040f",
            );
            assert_eq!(receipt.0, path);
            assert_eq!(receipt.state(), State::Unknown);
            receipt
                .record(&Outcome::Restored {
                    failure: "synthetic".into(),
                    notes: vec![],
                })
                .unwrap();
            assert_eq!(fs::read(path.join("result")).unwrap(), br#""restored""#);
            for (bytes, state) in [
                (r#""updated""#, State::Updated),
                (r#""restored""#, State::Restored),
                (r#""failed""#, State::Failed),
                (r#""unknown""#, State::Unknown),
            ] {
                fs::write(path.join("result"), bytes).unwrap();
                assert_eq!(Receipt(path.clone()).state(), state);
            }
        });
    }

    #[cfg(feature = "test-simulated-host")]
    #[test]
    fn pre_install_rechecks_the_signed_build_impact_lookup_and_pairing() {
        use crate::update::coordinator::{
            Candidate, ProductionVerifier, SourceRequirements, Verifier,
        };
        let files =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/marked-linux-dev-498");
        let candidate = Candidate {
            archive: fs::read(files.join("enclos-x86_64-unknown-linux-musl.tar.gz"))
                .unwrap()
                .into(),
            provenance: fs::read(files.join("attestation.jsonl")).unwrap().into(),
            requirements: SourceRequirements {
                repository: "victorbonnet/enclos".into(),
                workflow: "dev.yml".into(),
                reference: "refs/heads/main".into(),
            },
        };
        let verified =
            ProductionVerifier::for_preview_fixture(SelectedTrack::Dev, Offered::Dev, 497)
                .verify(&candidate)
                .unwrap();
        staged(|layout, store, receipt, _| {
            let db = layout.app_store();
            fs::create_dir_all(layout.config_file().parent().unwrap()).unwrap();
            fs::write(layout.config_file(), "").unwrap();
            let prefix = format!("enclos.{}.", layout.install_id().unwrap());
            let running = ["bridge", "work.proxy", "work.runtime"].map(|suffix| {
                crate::service::ServiceLabel::parse(&format!("{prefix}{suffix}")).unwrap()
            });
            let mut job: Job =
                serde_json::from_slice(&receipt.read("job", 128 * 1024).unwrap()).unwrap();
            job.builds = verified.builds();
            job.digest = verified.digest_hex();
            let accepts = |job: &Job, units: &[crate::service::ServiceLabel]| {
                receipt.before_install(layout, &db, job, &prefix)(&verified, units)
            };
            assert!(accepts(&job, &running));
            job.builds.installed += 1;
            assert!(!accepts(&job, &running));
            job.builds = verified.builds();
            job.builds.candidate += 1;
            assert!(!accepts(&job, &running));
            job.builds = verified.builds();
            job.digest = "0".repeat(64);
            assert!(!accepts(&job, &running));
            job.digest = verified.digest_hex();
            assert!(!accepts(&job, &running[..2]));
            fs::write(layout.config_file(), "enclos_releases=false").unwrap();
            assert!(!accepts(&job, &running));
            fs::write(layout.config_file(), "").unwrap();
            assert!(accepts(&job, &running));
            assert!(store.remove_device("phone").unwrap());
            assert!(!accepts(&job, &running));
        });
    }

    fn confirmed(case: &str) {
        let folder = tempfile::tempdir().unwrap();
        let bridge = bridge(folder.path());
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let device = store.device(&phone.id).unwrap().unwrap();
        let hub: &Hub = &bridge.hub;
        let layout = &hub.layout;
        fs::create_dir_all(layout.data()).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(layout.data(), fs::Permissions::from_mode(0o700)).unwrap();
        let selected = selection::compare_and_set(
            layout,
            selection::read(layout).unwrap(),
            SelectedTrack::Dev,
        )
        .unwrap();
        let op = MessageId::new("one").unwrap();
        let prepare = || super::super::tests::prepared(selected, 9, true);
        let ToDevice::HostUpdatePreviewed(reply) =
            hub.preview_with(&store, &device, PERSON, op.clone(), Os::Linux, |_| {
                prepare()
            })
        else {
            panic!()
        };
        let receipt = Receipt::for_device(layout, &device, &op);
        let result = hub.confirm_with(
            (&store, &device, PERSON),
            &op,
            &reply.preview,
            |_| Ok((prepare()?, ())),
            |receipt, binding, ()| {
                if case == "stage" {
                    receipt.write("job", b"collision")?;
                }
                receipt.stage_and_launch(&device, &op, binding, b"archive", b"bundle", || {
                    assert_ne!(case, "stage");
                    if case == "running" {
                        receipt.write("started", b"")?;
                    }
                    if case == "authority" {
                        store.set_host("other@example.org").unwrap();
                        return Ok(());
                    }
                    Err(io::Error::other("lost acknowledgement"))
                })
            },
        );
        if case == "stage" {
            assert_eq!(receipt.state(), State::Failed);
            result.unwrap();
        } else {
            assert_eq!(result.unwrap_err().0, ErrorCode::Unconfirmed);
            assert_eq!(receipt.state(), State::Unknown);
        }
        for name in ["archive", "provenance", "job"] {
            assert_eq!(
                receipt.0.join(name).exists(),
                matches!(case, "running" | "authority"),
                "{case} {name}"
            );
        }
        if case == "authority" {
            receipt
                .record(&Outcome::Restored {
                    failure: "synthetic".into(),
                    notes: vec![],
                })
                .unwrap();
            store.set_host(PERSON).unwrap();
            assert_eq!(
                hub.host_operation(&store, &device, PERSON, op.clone(), op.clone(), None),
                ToDevice::HostUpdateState {
                    of: op.clone(),
                    operation: op,
                    state: State::Restored
                }
            );
        }
        if case == "orphan" {
            assert!(
                receipt
                    .execute(layout, &bridge.store, |_, _, _| panic!("late worker"))
                    .is_err()
            );
        }
        assert!(receipt.claim().is_err());
    }

    #[test]
    fn staging_failure_is_final_and_removes_inputs() {
        confirmed("stage");
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn redirected_or_partial_receipts_prove_no_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let real = Receipt(dir.path().join("real"));
    real.claim().unwrap();
    real.record(&Outcome::Restored {
        failure: "synthetic".into(),
        notes: vec![],
    })
    .unwrap();
    let other = Receipt(dir.path().join("other"));
    std::os::unix::fs::symlink(&real.0, &other.0).unwrap();
    assert_eq!(other.state(), State::Unknown);
    std::fs::write(real.0.join("result"), br#""restored"#).unwrap();
    assert_eq!(real.state(), State::Unknown);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn separate_user_service_receives_only_a_host_key() {
    let dir = tempfile::tempdir().unwrap();
    let layout = Layout::at(dir.path());
    let key = "a".repeat(64);
    let command = service_command(&layout, &key).unwrap();
    assert_eq!(command.get_program(), "/usr/bin/systemd-run");
    let args: Vec<_> = command
        .get_args()
        .map(|arg| arg.to_str().unwrap())
        .collect();
    assert!(args.contains(&"--user"));
    assert!(args.contains(&"--property=Restart=no"));
    assert!(args.ends_with(&["--yes", "update", "--paired-operation", &key]));
    assert!(!args.iter().any(|a| a.starts_with("--unit=enclos.")));
}
