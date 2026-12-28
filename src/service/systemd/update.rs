//! Stricter than ordinary service status. During an update even a queued
//! start, a stale manager definition or a unit outside the engine's list
//! makes the inventory unusable.
use super::*;
use crate::layout::Layout;
use crate::service::LABEL_PREFIX;
use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

#[derive(PartialEq, Eq)]
pub(crate) struct UpdateUnit {
    pub running: bool,
    pub definition: String,
    pub identity: (u64, u64, u32),
}

fn capture(path: &Path, remaining: &mut u64) -> Result<(String, (u64, u64, u32)), ServiceError> {
    use rustix::fs::OFlags;
    let check = |meta: std::fs::Metadata| {
        // start() creates 0664 under umask 0002. Group write is acceptable
        // only for bytes that pass the full renderer comparison below.
        if !meta.is_file()
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o7002 != 0
            || meta.nlink() != 1
        {
            return Err(failed(path.display()));
        }
        Ok((meta.dev(), meta.ino(), meta.mode()))
    };
    let named = || check(std::fs::symlink_metadata(path).map_err(failed)?);
    let identity = named()?;
    let file = std::fs::File::options()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .map_err(failed)?;
    let limit = (*remaining).min(64 * 1024);
    let meta = file.metadata().map_err(failed)?;
    let size = meta.len();
    if check(meta)? != identity || size > limit {
        return Err(failed(path.display()));
    }
    let mut definition = String::new();
    (&file)
        .take(limit + 1)
        .read_to_string(&mut definition)
        .map_err(failed)?;
    if definition.len() as u64 != size || named()? != identity {
        return Err(failed(path.display()));
    }
    *remaining -= size;
    Ok((definition, identity))
}

fn failed(what: impl std::fmt::Display) -> ServiceError {
    ServiceError {
        what: format!("cannot establish update service scope: {what}"),
    }
}

impl Systemd {
    fn query(&self, args: &[&str]) -> Result<String, ServiceError> {
        let out = self.systemctl(args)?;
        if !out.status.success() {
            return Err(failed("systemctl query failed"));
        }
        String::from_utf8(out.stdout).map_err(failed)
    }

    pub(crate) fn update_inventory(
        &self,
        layout: &Layout,
        binary: &Path,
        allowed: &[ServiceLabel],
    ) -> Result<BTreeMap<String, UpdateUnit>, ServiceError> {
        self.checked_inventory(layout, binary, allowed, false)
    }

    pub(crate) fn update_reload(&self) -> Result<(), ServiceError> {
        self.available()?;
        self.must("read its unit files again", &["daemon-reload"])
    }

    /// Only for stopping trial services. A pending restart counts as running
    /// so it cannot pass as an initially inactive unit.
    pub(crate) fn update_stop_inventory(
        &self,
        layout: &Layout,
        binary: &Path,
        allowed: &[ServiceLabel],
    ) -> Result<BTreeMap<String, UpdateUnit>, ServiceError> {
        self.checked_inventory(layout, binary, allowed, true)
    }

    fn checked_inventory(
        &self,
        layout: &Layout,
        binary: &Path,
        allowed: &[ServiceLabel],
        stopping: bool,
    ) -> Result<BTreeMap<String, UpdateUnit>, ServiceError> {
        self.can_list()?;
        let prefix = format!("enclos.{}.", layout.install_id().map_err(failed)?);
        let mut units = BTreeMap::new();
        let mut remaining = 16 * 1024 * 1024;
        // installed() deliberately ignores malformed names. Refuse them
        // here, including symlinks and files outside the expected layout.
        for entry in std::fs::read_dir(&self.units_dir).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let name = entry.file_name();
            if !name.as_encoded_bytes().starts_with(prefix.as_bytes()) {
                continue;
            }
            let name = name.to_str().ok_or_else(|| failed("invalid unit name"))?;
            let Some(label) = name.strip_suffix(".service") else {
                continue;
            };
            let label = allowed
                .iter()
                .find(|l| l.as_str() == label)
                .ok_or_else(|| failed(name))?;
            let (definition, identity) = capture(&entry.path(), &mut remaining)?;
            if !matches_install(&definition, layout, binary, label, &prefix) {
                return Err(failed(name));
            }
            let shown = self.query(&[
                "show", "--all",
                "--property=Id,LoadState,ActiveState,MainPID,Job,FragmentPath,DropInPaths,NeedDaemonReload",
                name,
            ])?;
            units.insert(
                label.to_string(),
                UpdateUnit {
                    running: running(&shown, name, &entry.path(), stopping)?,
                    definition,
                    identity,
                },
            );
        }
        // A missing file by itself is not a stop confirmation. Also look
        // for loaded units (including jobs) which have lost their file.
        let loaded = self.query(&[
            "list-units",
            "--all",
            "--plain",
            "--full",
            "--no-legend",
            "--no-pager",
            "--type=service",
            &format!("{prefix}*.service"),
        ])?;
        for line in loaded.lines().filter(|l| !l.trim().is_empty()) {
            let name = line
                .split_whitespace()
                .next()
                .and_then(|n| n.strip_suffix(".service"))
                .ok_or_else(|| failed("unexpected list-units response"))?;
            if !units.contains_key(name) {
                return Err(failed(name));
            }
        }
        let jobs = self.query(&[
            "list-jobs",
            "--no-legend",
            "--no-pager",
            "--full",
            &format!("{prefix}*.service"),
        ])?;
        if !jobs.trim().is_empty() {
            return Err(failed("pending service job"));
        }
        Ok(units)
    }

    /// A unit of another install whose program is `binary`, if there is one:
    /// an update replaces the binary under it, and migrates only this
    /// install's databases. Only this user's unit folder is looked at, and
    /// only for `binary` as this install spells it.
    pub(crate) fn update_other_install(
        &self,
        layout: &Layout,
        binary: &Path,
    ) -> Result<Option<String>, ServiceError> {
        let own = format!("enclos.{}.", layout.install_id().map_err(failed)?);
        let exec = format!("ExecStart={} ", quoted(&binary.display().to_string()));
        for entry in std::fs::read_dir(&self.units_dir).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with(LABEL_PREFIX)
                || name.starts_with(&own)
                || !name.ends_with(".service")
            {
                continue;
            }
            // One that cannot be read may name it.
            let mut text = Vec::new();
            std::fs::File::options()
                .read(true)
                .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
                .open(entry.path())
                .and_then(|file| file.take(64 * 1024).read_to_end(&mut text))
                .map_err(|e| failed(format!("{name}: {e}")))?;
            if String::from_utf8_lossy(&text)
                .lines()
                .any(|line| line.starts_with(&exec))
            {
                return Ok(Some(name));
            }
        }
        Ok(None)
    }

    /// Recovery must validate even definitions currently absent from disk.
    pub(crate) fn validate_saved_unit(
        layout: &Layout,
        binary: &Path,
        label: &ServiceLabel,
        text: &str,
    ) -> Result<(), ServiceError> {
        let prefix = format!("enclos.{}.", layout.install_id().map_err(failed)?);
        if !matches_install(text, layout, binary, label, &prefix) {
            return Err(failed(label));
        }
        Ok(())
    }

    /// Puts back the exact definition that `stop` removed, and starts it now
    /// and at each login. `start` would render it again instead, and replace
    /// what is there; here anything already under the name is refused.
    pub(crate) fn update_start(
        &self,
        label: &ServiceLabel,
        definition: &str,
    ) -> Result<(), ServiceError> {
        self.available()?;
        let name = unit_name(label);
        self.put_back(&name, definition)
            .map_err(|e| failed(format!("{name} cannot be put back: {e}")))?;
        self.must("read its unit files again", &["daemon-reload"])?;
        self.must(&format!("start {label}"), &["enable", "--now", &name])
    }

    fn put_back(&self, name: &str, definition: &str) -> std::io::Result<()> {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        use std::io::Write;
        // Ignore leftovers from interrupted starts. Only clean up a stage
        // this call created, never a pre-existing file in the unit directory.
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(std::io::Error::other)?;
        let stage = self
            .units_dir
            .join(format!(".update-{:032x}", u128::from_le_bytes(nonce)));
        let mut file = std::fs::File::options()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&stage)?;
        let placed = file
            .write_all(definition.as_bytes())
            .and_then(|()| file.sync_all())
            .and_then(|()| {
                let path = self.units_dir.join(name);
                Ok(renameat_with(
                    CWD,
                    &stage,
                    CWD,
                    &path,
                    RenameFlags::NOREPLACE,
                )?)
            });
        if placed.is_err() {
            let _ = std::fs::remove_file(&stage);
        }
        placed?;
        std::fs::File::open(&self.units_dir)?.sync_all()
    }
}

fn running(shown: &str, name: &str, path: &Path, stopping: bool) -> Result<bool, ServiceError> {
    let mut fields = BTreeMap::new();
    for line in shown.lines() {
        let (key, value) = line.split_once('=').ok_or_else(|| failed(name))?;
        if fields.insert(key, value).is_some() {
            return Err(failed(name));
        }
    }
    let get = |key| fields.get(key).copied().ok_or_else(|| failed(name));
    if get("Id")? != name
        || get("LoadState")? != "loaded"
        || Path::new(get("FragmentPath")?) != path
        || !get("DropInPaths")?.is_empty()
        || get("NeedDaemonReload")? != "no"
        || !matches!(get("Job")?, "" | "0")
    {
        return Err(failed(name));
    }
    match (
        get("ActiveState")?,
        get("MainPID")?.parse::<u32>().map_err(failed)?,
    ) {
        ("activating", 0) if stopping => Ok(true),
        ("active", 1..) => Ok(true),
        ("inactive" | "failed", 0) => Ok(false),
        _ => Err(failed(name)),
    }
}

fn matches_install(
    text: &str,
    layout: &Layout,
    binary: &Path,
    label: &ServiceLabel,
    prefix: &str,
) -> bool {
    let Some(suffix) = label.as_str().strip_prefix(prefix) else {
        return false;
    };
    let Some(program) = binary.to_str() else {
        return false;
    };
    // Compare the entire definition to the service writer's rendering.
    // Only the port, timeout and optional per-login environment vary.
    let Some(command) = text
        .lines()
        .find_map(|l| l.strip_prefix(&format!("ExecStart={} ", quoted(program))))
    else {
        return false;
    };
    let words: Vec<_> = command
        .split_ascii_whitespace()
        .map(|w| w.trim_matches('"'))
        .collect();
    let port = |s: &str| s.parse::<u16>().is_ok_and(|n| n != 0);
    let (owner, log) = match (suffix.split_once('.'), words.as_slice()) {
        (None, ["app", "serve", "--port", p, "--transport", transport])
            if suffix == "bridge"
                && port(p)
                && transport
                    .parse::<crate::bridge::transport::Transport>()
                    .is_ok() =>
        {
            (Owner::Install, layout.app_bridge_log())
        }
        (Some((sandbox, service)), args) => {
            let valid = match (service, args) {
                ("proxy", ["proxy", "run", name, "--record", "--port", p]) => {
                    *name == sandbox && port(p)
                }
                ("holder", ["holder", "run", name]) => *name == sandbox,
                ("proxy" | "holder", _) => false,
                (_, ["launch", name, kind]) => *name == sandbox && *kind == service,
                _ => false,
            };
            if !valid {
                return false;
            }
            (
                Owner::Sandbox,
                layout
                    .sandbox_dir(sandbox)
                    .join("logs")
                    .join(format!("{service}.log")),
            )
        }
        _ => return false,
    };
    let Some(seconds) = text
        .lines()
        .find_map(|l| l.strip_prefix("TimeoutStopSec=")?.parse().ok())
    else {
        return false;
    };
    let mut env = layout.env();
    for line in text
        .lines()
        .filter_map(|l| l.strip_prefix("Environment="))
        .skip(env.len())
    {
        let Some((key, value)) = line.trim_matches('"').split_once('=') else {
            return false;
        };
        if !(key == "DBUS_SESSION_BUS_ADDRESS" || (owner == Owner::Install && key == "PATH"))
            || env.iter().any(|(k, _)| k == key)
        {
            return false;
        }
        env.push((key.to_owned(), value.replace("%%", "%")));
    }
    let unit = ServiceUnit {
        label: label.clone(),
        program: binary.into(),
        args: words.into_iter().map(Into::into).collect(),
        env,
        owner,
        log,
        stop_timeout: Duration::from_secs(seconds),
    };
    unit_file(&unit).is_ok_and(|expected| expected == text)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn update_requires_the_installed_program_layout_and_generated_definition() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::at(dir.path());
        let prefix = format!("enclos.{}.", layout.install_id().unwrap());
        let mut unit = ServiceUnit {
            program: dir.path().join("enclos"),
            owner: Owner::Install,
            label: ServiceLabel::parse(&format!("{prefix}bridge")).unwrap(),
            args: ["app", "serve", "--port", "1234", "--transport", "tailscale"]
                .map(Into::into)
                .to_vec(),
            log: layout.app_bridge_log(),
            env: layout.env(),
            stop_timeout: Duration::from_secs(90),
        };
        unit.env.push(("PATH".into(), "/bin".into()));
        let valid = |u: &ServiceUnit, text: &str| {
            matches_install(text, &layout, &u.program, &u.label, &prefix)
        };
        let text = unit_file(&unit).unwrap();
        assert!(valid(&unit, &text));
        assert!(!valid(&unit, &text.replace("ENCLOS_HOME", "OTHER_HOME")));
        assert!(!valid(
            &unit,
            &text.replace("ExecStart=", "ExecStop=/bin/false\nExecStart=")
        ));
        assert!(!valid(&unit, &text.replace("/enclos\"", "/another\"")));
        unit.label = ServiceLabel::parse(&format!("{prefix}home.proxy")).unwrap();
        unit.owner = Owner::Sandbox;
        unit.log = layout.sandbox_dir("home").join("logs/proxy.log");
        unit.env = layout.env();
        unit.args = ["proxy", "run", "home", "--record", "--port", "41000"]
            .map(Into::into)
            .to_vec();
        let text = unit_file(&unit).unwrap();
        assert!(valid(&unit, &text));
        assert!(!valid(&unit, &text.replace("\"home\"", "\"other\"")));
    }
    #[test]
    fn a_unit_of_another_install_on_the_same_binary_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::at(dir.path().join("enclos"));
        let units = dir.path().join("units");
        std::fs::create_dir(&units).unwrap();
        let manager = Systemd::for_user(&units);
        let binary = Path::new("/opt/enclos");
        let other = || manager.update_other_install(&layout, binary);
        let own = format!("enclos.{}.bridge.service", layout.install_id().unwrap());
        for (name, program) in [
            (own.as_str(), "/opt/enclos"),
            ("enclos.deadbeef.bridge.service", "/opt/enclos-2"),
            ("someone.service", "/opt/enclos"),
        ] {
            std::fs::write(
                units.join(name),
                format!("ExecStart=\"{program}\" \"app\"\n"),
            )
            .unwrap();
        }
        assert_eq!(other().unwrap(), None);
        let name = "enclos.deadbeef.work.proxy.service";
        std::fs::write(units.join(name), "ExecStart=\"/opt/enclos\" \"proxy\"\n").unwrap();
        assert_eq!(other().unwrap().as_deref(), Some(name));
        // One that cannot be read may name it: refused, not passed over.
        std::fs::remove_file(units.join(name)).unwrap();
        std::fs::create_dir(units.join(name)).unwrap();
        assert!(other().is_err());
    }

    #[test]
    fn interrupted_stage_does_not_block_or_get_reused_by_a_retry() {
        let dir = tempfile::tempdir().unwrap();
        let manager = Systemd::for_user(dir.path());
        let leftover = dir.path().join(".a.service.update");
        std::fs::write(&leftover, "partial").unwrap();
        manager.put_back("a.service", "saved").unwrap();
        assert!(manager.put_back("a.service", "other").is_err());
        assert_eq!(
            std::fs::read_to_string(dir.path().join("a.service")).unwrap(),
            "saved"
        );
        assert_eq!(std::fs::read_to_string(leftover).unwrap(), "partial");
        assert_eq!(dir.path().read_dir().unwrap().count(), 2);
    }

    #[test]
    fn pending_restart_only_counts_as_running_for_stop() {
        let shown = "Id=a.service\nLoadState=loaded\nFragmentPath=/a\nNeedDaemonReload=no\nDropInPaths=\nActiveState=activating\nMainPID=0\nJob=\n";
        let check = |s: &str, stopping| running(s, "a.service", Path::new("/a"), stopping);
        assert!(check(shown, true).unwrap());
        assert!(check(shown, false).is_err());
        for bad in [
            shown.replace("Job=", "Job=27"),
            shown.replace("DropInPaths=", "DropInPaths=/extra"),
            shown.replace("PID=0", "PID=42"),
        ] {
            assert!(check(&bad, true).is_err());
        }
    }

    #[test]
    fn update_status_rejects_pending_jobs_missing_fields_and_transitions() {
        let shown = "Id=a.service\nLoadState=loaded\nFragmentPath=/a\nNeedDaemonReload=no\nDropInPaths=\nActiveState=inactive\nMainPID=0\nJob=\n";
        let check = |s: &str| running(s, "a.service", Path::new("/a"), false);
        assert!(!check(shown).unwrap());
        for bad in ["Job=27", "", "Job=\nJob="] {
            assert!(check(&shown.replace("Job=", bad)).is_err());
        }
        assert!(check(&shown.replace("inactive", "deactivating")).is_err());
        assert!(
            check(
                &shown
                    .replace("inactive", "active")
                    .replace("PID=0", "PID=42")
            )
            .unwrap()
        );
    }
}
