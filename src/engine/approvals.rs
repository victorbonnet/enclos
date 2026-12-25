//! An approval changes only the scope the phone saw, under the state lock.
use super::pending::Recorded;
use super::{Engine, PolicyApplied};
use crate::error::{Error, Result};
use crate::model::{audit::Actor, sandbox::SandboxName};
use crate::net::host::{AllowEntry, HostPattern};
use crate::policy::sha256_hex;
use enclos_protocol::approval::{Access, AccessKind};
use toml_edit::{Array, DocumentMut, Item, Table};

/// `access` as the policy would hold it, so two spellings of one scope are
/// one request: a destination normalized, a path with its symlinks
/// resolved. One that does not parse stays as it is; planning refuses it.
pub fn normalized(access: &Access) -> Access {
    let mut access = access.clone();
    match access.kind {
        AccessKind::Network => {
            if let Ok(entry) = AllowEntry::parse(&access.target) {
                access.target = entry.to_string();
            } else if let Ok((host, port)) = crate::net::host::split_port(access.target.trim())
                && let Ok(ip) = host.parse::<std::net::IpAddr>()
                && matches!(
                    crate::net::addr::classify(ip),
                    crate::net::addr::AddrClass::Blocked(_)
                )
            {
                // Such a destination stays unavailable. Keep the proxy's explicit-port
                // spelling so its refusal and an explicit request have one identity.
                access.target = crate::model::net::destination(&ip.to_string(), port);
            }
        }
        AccessKind::Write => {
            let path = std::path::Path::new(&access.target);
            if grant_path(path, &access.target) {
                access.target = crate::policy::paths::real_path(path).display().to_string();
            }
        }
        AccessKind::Read => {}
    }
    access
}

pub struct AccessPlan {
    pub revision: String,
    pub change: String,
    /// The exact entry written to the policy: a normalized destination, or
    /// a writable path with its symlinks resolved.
    pub scope: String,
    pub restart: bool,
    before: String,
    after: String,
}
fn refused(what: impl Into<String>) -> Error {
    Error::Session { what: what.into() }
}

fn grant_path(path: &std::path::Path, target: &str) -> bool {
    path.is_absolute()
        && path.parent().is_some()
        && !target.split('/').any(|p| p == "." || p == "..")
}

/// Local names an outside party cannot register, so cannot point at the
/// host's network later (DNS rebinding): the only names whose private
/// addresses an agent may ask for from the phone (ADR 0046).
const LOCAL_NAME_SUFFIXES: &[&str] = &[".local", ".home.arpa", ".internal", ".lan"];

/// Folders under the user's home that hold code or settings the host runs
/// outside any sandbox: macOS's `Library` (launch agents, editor and IDE
/// settings), apps, and the usual personal `bin` folders.
const HOME_RUN_FOLDERS: &[&str] = &["Library", "Applications", "bin", "go/bin"];

/// Whether `a` is, or is inside, `b`. On macOS without case: its usual file
/// system does not tell `~/library` from `~/Library`, and a folder that does
/// not exist yet keeps the case the agent wrote.
fn within(a: &std::path::Path, b: &std::path::Path) -> bool {
    if cfg!(target_os = "macos") {
        let lower =
            |p: &std::path::Path| std::path::PathBuf::from(p.to_string_lossy().to_lowercase());
        lower(a).starts_with(lower(b))
    } else {
        a.starts_with(b)
    }
}

/// Why a writable path an agent asks for lets the agent run code on the
/// host, if it does: the path is, holds or is inside a place the host reads
/// settings or programs from (ADR 0046). The preview leads with it, so this
/// grant does not read like an ordinary project folder's. Approval does not
/// refuse it: the host's person decides, as in the policy editor. `target`
/// and `home` are real paths; `path` is the host's `PATH`.
pub(crate) fn write_risk(
    target: &std::path::Path,
    home: &std::path::Path,
    path: &[std::path::PathBuf],
) -> Option<String> {
    use std::path::{Component, Path};
    let runs = "what an agent writes there can run as you, outside the sandbox";
    if let Ok(rest) = target.strip_prefix(home) {
        if rest.components().any(|c| match c {
            Component::Normal(part) => part.to_string_lossy().starts_with('.'),
            _ => false,
        }) {
            return Some(format!(
                "{} is or is inside a hidden file or folder, where shell startup files and git, editor and tool settings live: {runs}.",
                target.display()
            ));
        }
        // Both ways: a grant on `~/go` covers `~/go/bin`.
        if let Some(folder) = HOME_RUN_FOLDERS
            .iter()
            .find(|f| within(rest, Path::new(f)) || within(Path::new(f), rest))
        {
            return Some(format!(
                "{} is, holds or is inside ~/{folder}, which holds programs or settings the host runs: {runs}.",
                target.display()
            ));
        }
    }
    if let Some(folder) = path
        .iter()
        .find(|p| p.is_absolute() && (within(target, p) || within(p, target)))
    {
        return Some(format!(
            "{} is, holds or is inside {}, a folder on the host's PATH: an agent could replace programs the host runs, outside the sandbox.",
            target.display(),
            folder.display()
        ));
    }
    None
}

/// Keep the policy result and its qualification within the reply limit,
/// regardless of the requested path's length.
const READ_ADVICE: &str = "The sandbox policy has no read denial covering the requested path, so no approval request was sent. The policy check does not tell whether the sandbox can read the path or why a read failed.";

/// The host's `PATH`, each folder as a real path.
fn host_path() -> Vec<std::path::PathBuf> {
    std::env::var_os("PATH")
        .map(|p| {
            std::env::split_paths(&p)
                .filter(|p| p.is_absolute())
                .map(|p| crate::policy::paths::real_path(&p))
                .collect()
        })
        .unwrap_or_default()
}

/// Added to the audit outcome of a change from the phone that waits.
pub(super) const WAITS: &str = "; it waits for running work before the sandbox restarts into it";

impl Engine {
    pub fn deny_access(&self, by: &Actor, name: &SandboxName, id: &str) -> Result<()> {
        self.write(
            by,
            "app approval deny",
            Some(format!("{name} {id}")),
            |_: &()| "denied; policy unchanged".into(),
            |_| Ok(()),
        )
    }

    /// What to tell an agent that asks for access sandbox `name` already
    /// has, if `access` is such a request. No approval can add to it, so the
    /// person would get a request they cannot approve, and the agent would
    /// wait for a grant that cannot come.
    ///
    /// - A write inside the sandbox home or a folder the policy grants
    ///   (#456): a folder inside one the sandbox writes is never a grant of
    ///   its own. A path the policy keeps unreadable or read-only gets no
    ///   such answer: the sandbox cannot write it, and the request is
    ///   planned, and refused, as before.
    /// - A read of a path no read denial and no enclos folder covers: the
    ///   plan refuses every read request, and an approval could only ever
    ///   lift a denial, of which this path has none. The answer says only
    ///   that, the same for every such path: it does not say whether the
    ///   sandbox can read the path, nor the cause of any failed read. A path a
    ///   denial covers gets no such answer: the person still sees what the
    ///   agent asked for, and only the host can lift a denial.
    /// - A public network scope whose host and port match the proxy's
    ///   active policy, with no pending transaction or file edit.
    pub fn already_allowed(&self, name: &SandboxName, access: &Access) -> Result<Option<String>> {
        use crate::policy::paths::{FsPaths, Kept, PathContext, is_within, real_path};
        if access.kind == AccessKind::Network {
            return self.network_already_allowed(name, access);
        }
        let path = std::path::Path::new(&access.target);
        if !path.is_absolute() {
            return Ok(None);
        }
        let policy = self.policy(name)?.snapshot.policy;
        let ctx = PathContext {
            user_home: self.layout.user_home().to_owned(),
            sandbox_home: self.layout.sandbox_home(name.as_str()),
        };
        let protected = self.layout.protected();
        let kept = Kept {
            protected: &protected,
            program: self.exe.as_slice(),
        };
        let paths = FsPaths::of(&policy.fs, &ctx, kept).map_err(refused)?;
        let real = real_path(path);
        let held = |list: &[std::path::PathBuf]| list.iter().any(|p| is_within(&real, p));
        let in_home = is_within(&real, &paths.home);
        // enclos's own folders hold the sandbox home, the one part of them
        // a sandbox reads and writes.
        if held(&paths.read_deny) || (!in_home && held(&paths.protected)) {
            return Ok(None);
        }
        if access.kind == AccessKind::Read {
            return Ok(Some(READ_ADVICE.into()));
        }
        if held(&paths.read_only) || held(&paths.program) || held(&paths.links) {
            return Ok(None);
        }
        let outer = if in_home {
            "the sandbox home".to_owned()
        } else if let Some(folder) = paths.writes.iter().find(|w| is_within(&real, w)) {
            folder.display().to_string()
        } else {
            return Ok(None);
        };
        Ok(Some(format!(
            "{} is inside {outer}, which {name}'s policy already lets the sandbox write, so there is nothing for the person to approve and no request was sent. If a write or a command there was refused, the refusal did not come from missing access in the enclos policy: look at the runtime's own command approval, the file's permissions, or whether the path exists.",
            real.display()
        )))
    }

    fn network_already_allowed(
        &self,
        name: &SandboxName,
        access: &Access,
    ) -> Result<Option<String>> {
        use crate::model::net::Reason;
        use crate::net::{addr::AddrClass, local::classify_on_host};
        use crate::proxy::decide::{Destination, allowed};

        let Some(dest) = Destination::parse_target(&access.target) else {
            return Ok(None);
        };
        if access.private
            || dest
                .ip
                .is_some_and(|ip| classify_on_host(ip) != AddrClass::Global)
            || LOCAL_NAME_SUFFIXES
                .iter()
                .any(|suffix| dest.host.ends_with(suffix))
        {
            return Ok(None);
        }
        // Read the proxy log before taking the policy lock: an agent can
        // request an already-allowed destination repeatedly, and the log
        // query must not hold up policy writers.
        let denied = self.net_denied(name)?;
        // A writer may have changed the file without publishing its snapshot
        // yet. If it holds the lock, leave the request visible.
        let Some(_lock) = self.state.try_lock()? else {
            return Ok(None);
        };
        let view = self.policy(name)?;
        if view.pending.is_some()
            || !allowed(&view.snapshot.policy, &dest)
            || view
                .snapshot
                .layer_without_its_runtime(self.record(name)?.runtime)
                .is_some()
            || self.layout.read_policy(name.as_str())? != view.snapshot.overrides_text()
        {
            return Ok(None);
        }
        // The proxy resolves names when it connects. Keep a request visible
        // when its log gives evidence of an address refusal for that scope.
        if dest.ip.is_none()
            && denied.iter().any(|d| {
                matches!(d.reason, Reason::PrivateAddress | Reason::BlockedAddress)
                    && Destination::parse(&d.host, d.port)
                        .is_ok_and(|logged| logged.host == dest.host)
            })
        {
            return Ok(None);
        }
        Ok(Some(
            "The active sandbox policy already lets the sandbox connect to the requested host and port on public addresses, so there is nothing for the person to approve and no approval request was sent. If the connection was refused, something other than a missing host or port grant caused the refusal. Check the proxy log for address refusals, name resolution, or connection errors."
                .into(),
        ))
    }

    /// Refusals that do not depend on the active or pending policy. Other
    /// planning errors stay visible to the host's person.
    pub(crate) fn permanent_access_refusal(
        &self,
        name: &SandboxName,
        access: &Access,
    ) -> Option<String> {
        use crate::policy::paths::{is_within, real_path};
        use std::path::Path;

        match access.kind {
            AccessKind::Network => {
                if access.target.contains('*') {
                    return Some("Name one destination, without a wildcard.".into());
                }
                AllowEntry::parse(&access.target).err().map(|err| {
                    format!("Request one reachable host name or IP address, with a port if needed. {err}")
                })
            }
            AccessKind::Write => {
                let path = Path::new(&access.target);
                if !grant_path(path, &access.target) {
                    return Some(
                        "Name one absolute path, without . or .. or a filesystem root.".into(),
                    );
                }
                if access.private {
                    return Some("Private addresses apply only to network access. Request the writable path without a private-address opt-in.".into());
                }
                let real = real_path(path);
                let home = real_path(self.layout.user_home());
                if within(&home, &real) {
                    return Some("The requested path is your home folder or holds it. Request a specific writable path inside it.".into());
                }
                let own_home = real_path(&self.layout.sandbox_home(name.as_str()));
                if self.layout.protected().iter().any(|root| {
                    crate::policy::validate::overlaps_protected_write(
                        &real,
                        &real_path(root),
                        &own_home,
                    )
                }) {
                    return Some("This write would cover files protected by enclos. Request a writable path outside those protected paths.".into());
                }
                None
            }
            AccessKind::Read => {
                let path = Path::new(&access.target);
                if !path.is_absolute() {
                    return Some("A relative read path cannot be reviewed. Use the absolute path so the host's person can review a denied read.".into());
                }
                let real = real_path(path);
                // Some protected roots only deny writes. Use the paths
                // hidden from reads on both backends.
                let sandboxes = real_path(&self.layout.sandboxes_dir());
                let own = real_path(&self.layout.sandbox_dir(name.as_str()));
                let other_sandbox =
                    real != sandboxes && is_within(&real, &sandboxes) && !is_within(&real, &own);
                if other_sandbox
                    || self.layout.hidden_files().iter().any(|p| {
                        real.as_os_str()
                            .as_encoded_bytes()
                            .starts_with(real_path(p).as_os_str().as_encoded_bytes())
                    })
                    || self
                        .layout
                        .hidden_dirs()
                        .iter()
                        .any(|p| is_within(&real, &real_path(p)))
                {
                    return Some("The requested path is protected by enclos and a policy change cannot grant read access. Ask the host's person to provide shareable files in a workspace.".into());
                }
                None
            }
        }
    }

    pub fn access_plan(&self, name: &SandboxName, access: &Access) -> Result<AccessPlan> {
        use crate::policy::paths::real_path;

        if access.target.len() > 4096 || enclos_protocol::visible::has_hidden(&access.target, false)
        {
            return Err(refused(
                "The requested target is too long or contains hidden characters.",
            ));
        }
        if let Some(reason) = self.permanent_access_refusal(name, access) {
            return Err(refused(reason));
        }
        let view = self.policy(name)?;
        // One that waits for running work takes this scope along.
        let Some((base, _)) = self.phone_base(&view) else {
            return Err(refused(
                "A policy change is pending. Apply or discard it on the host first.",
            ));
        };
        let before = self.layout.read_policy(name.as_str())?;
        let current = self.checked_policy(name, &before)?;
        if current.policy != base.policy {
            return Err(refused(
                "The policy file has unapplied edits. Review them on the host first.",
            ));
        }
        let mut doc = before
            .parse::<DocumentMut>()
            .map_err(|e| refused(e.to_string()))?;
        let mut expected = current.policy.clone();
        let scope;
        let change = match access.kind {
            AccessKind::Network => {
                let entry =
                    AllowEntry::parse(&access.target).map_err(|e| refused(e.to_string()))?;
                let target = entry.to_string();
                let local_name = match &entry.host {
                    HostPattern::Exact(host) => {
                        Some(LOCAL_NAME_SUFFIXES.iter().any(|s| host.ends_with(s)))
                    }
                    _ => None,
                };
                if access.private && local_name == Some(false) {
                    return Err(refused(format!(
                        "From the phone, private addresses can be approved for an IP address or a local name ({}). {} is a public name its owner could point at your network later; add it in the app's policy editor or with `enclos policy edit` on the host if you mean it.",
                        LOCAL_NAME_SUFFIXES.join(", "),
                        entry.host_text()
                    )));
                }
                scope = target.clone();
                if !expected.net.allow.contains(&target) {
                    add(&mut doc, "network", "allow_add", &target)?;
                }
                if !expected.net.allow.contains(&target) {
                    expected.net.allow.push(target.clone());
                }
                if access.private {
                    if !expected.net.private.contains(&entry.host_text()) {
                        add(&mut doc, "network", "private_add", &entry.host_text())?;
                    }
                    if !expected.net.private.contains(&entry.host_text()) {
                        expected.net.private.push(entry.host_text());
                    }
                }
                format!(
                    "Allow {target}{} for every agent in {name}. Future connections are allowed without another approval.",
                    match (access.private, local_name) {
                        (false, _) => String::new(),
                        (true, Some(true)) => format!(
                            ", opting {} into private addresses, whatever it resolves to on your network, on every port the policy already allows",
                            entry.host_text()
                        ),
                        (true, _) => ", opting this host into private addresses on every port the policy already allows".to_owned(),
                    }
                )
            }
            AccessKind::Write => {
                // Store the resolved destination: changing a symlink after approval cannot
                // redirect the persistent grant to another host folder.
                let real = real_path(std::path::Path::new(&access.target));
                let home = real_path(self.layout.user_home());
                let risk = write_risk(&real, &home, &host_path());
                let target = real.display().to_string();
                scope = target.clone();
                if !expected.fs.write.contains(&target) {
                    add(&mut doc, "filesystem", "write_add", &target)?;
                    expected.fs.write.push(target.clone());
                }
                format!(
                    "{}Allow every agent in {name} to create, change or delete files at {target} and everything beneath it, hidden files and folders included (such as .git, .envrc or .vscode), which tools on the host may read and run outside the sandbox. A running sandbox restarts to apply it, once its agents' running work ends or after an hour. Future writes in this scope need no further approval.",
                    risk.map(|r| format!("Warning: {r} ")).unwrap_or_default()
                )
            }
            AccessKind::Read => {
                return Err(refused(
                    "Read denials protect sensitive paths. This request cannot remove them; review the policy on the host.",
                ));
            }
        };
        let after = doc.to_string();
        let snapshot = self.checked_policy(name, &after)?;
        // Resolution must add exactly this scope, with no implicit template or adapter changes.
        for list in [
            &mut expected.fs.write,
            &mut expected.net.allow,
            &mut expected.net.private,
        ] {
            list.sort();
            list.dedup();
        }
        if snapshot.policy != expected {
            return Err(refused(
                "This request would change more than the scope shown. Review the policy on the host.",
            ));
        }
        let restart = !snapshot.policy.same_at_launch(&view.snapshot.policy)
            && !self.sessions_under_rules(name)?.is_empty();
        let revision = sha256_hex(
            format!(
                "{}:{}:{}:{restart}",
                base.id,
                sha256_hex(before.as_bytes()),
                snapshot.id
            )
            .as_bytes(),
        );
        Ok(AccessPlan {
            revision,
            change,
            scope,
            restart,
            before,
            after,
        })
    }

    pub fn approve_access(
        &self,
        by: &Actor,
        name: &SandboxName,
        access: &Access,
        revision: &str,
    ) -> Result<PolicyApplied> {
        // What the policy received, which the person saw: the agent's own
        // spelling may differ (a symlink, a host's case or port)
        let written = std::cell::RefCell::new(String::new());
        let recorded = self.write(
            by,
            "app approval",
            Some(format!("{name} {:?} {}", access.kind, access.target)),
            |(_, waits): &(Recorded, bool)| {
                format!(
                    "approved the requested policy scope: {}{}{}",
                    written.borrow(),
                    if access.private {
                        ", private addresses"
                    } else {
                        ""
                    },
                    if *waits { WAITS } else { "" }
                )
            },
            |lock| {
                let plan = self.access_plan(name, access)?;
                *written.borrow_mut() = plan.scope.clone();
                if plan.revision != revision {
                    return Err(refused(
                        "The policy changed. Review the refreshed request before approving.",
                    ));
                }
                let snapshot = self.checked_policy(name, &plan.after)?;
                // The plan was made under the same lock as this write.
                debug_assert_eq!(self.layout.read_policy(name.as_str())?, plan.before);
                self.propose_from_phone(lock, by, name, &plan.after, &snapshot)
            },
        )?;
        self.restart_unless_waiting(by, name, recorded)
    }

    /// A fresh description, not an independent grant: the active snapshot
    /// remains authority. It goes into every model turn, so it names the
    /// grants but only counts the read denials, a long list of host paths.
    pub fn access_context(&self, name: &SandboxName) -> Result<String> {
        let view = self.policy(name)?;
        let p = view.snapshot.policy;
        Ok(format!(
            "Enclos sandbox {name}, active policy {}. All agents share these grants. Network mode: {:?}; allowed destinations: {}; private destinations: {}. Writable paths: {}. Sensitive paths ({} of them: credentials, keys, histories, browser data) cannot be read, and no request can change that. These are current grants, not permission to bypass a refusal. If blocked, use enclos_request_access; do not retry until the person approves. Approved access persists, so do not ask again within its scope.",
            view.snapshot.id,
            p.net.mode,
            p.net.allow.join(", "),
            p.net.private.join(", "),
            p.fs.write.join(", "),
            p.fs.read_deny.len()
        ))
    }
}
fn add(doc: &mut DocumentMut, section: &str, key: &str, value: &str) -> Result<()> {
    if doc.get(section).is_none() {
        doc[section] = Item::Table(Table::new());
    }
    if doc[section].get(key).is_none() {
        doc[section][key] = toml_edit::value(Array::new());
    }
    let list = doc[section][key]
        .as_array_mut()
        .ok_or_else(|| refused("The policy list is not an array."))?;
    if !list.iter().any(|v| v.as_str() == Some(value)) {
        list.push(value);
    }
    Ok(())
}
